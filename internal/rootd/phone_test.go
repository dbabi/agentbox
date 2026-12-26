package rootd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"

	"golang.org/x/crypto/ssh"
)

// phoneRig is a pkRig whose file.write runs the test effect, which counts its runs, and whose alerts keep their
// Click URLs: approve.sock's phone calls on a ready phone path, on a fake clock.
type phoneRig struct {
	*pkRig
	ran    atomic.Int32
	clicks []string // each alert's Click URL, "" for none, as alerts holds its text; under mu
}

func newPhoneRig(t *testing.T) *phoneRig {
	t.Helper()
	x := &phoneRig{pkRig: newPKRig(t)}
	x.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { x.ran.Add(1); return nil, nil }
	x.s.cfg.AlertClick = func(title, msg, click string) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.alerts, x.clicks = append(x.alerts, title+": "+msg), append(x.clicks, click)
		return nil
	}
	return x
}

// confirmed is a confirmed passkey of approver name, whose SSH key k signs its confirm, through passkey.register,
// passkey.finish and passkey.confirm: its key and registration id.
func (x *phoneRig) confirmed(t *testing.T, name string, k ssh.Signer, alg int64) (*webauthntest.Key, string) {
	t.Helper()
	reg, key := x.probation(t, name, alg)
	id, _ := x.confirmP(t, reg)
	if rep := x.approveWith(t, k, id); rep["state"] != "executed" || x.passkey(reg) != "confirmed" {
		t.Fatalf("confirm %s: %v, the passkey %s", reg, rep, x.passkey(reg))
	}
	return key, reg
}

// stored is a passkey of approver name for the box rp in state, with counter n, put straight into the table, as
// passkey.finish and passkey.confirm leave one: the races need one a round. Its key and registration id.
func (x *phoneRig) stored(t *testing.T, name, rp, state string, alg, n int64) (*webauthntest.Key, string) {
	t.Helper()
	k, reg := webauthntest.NewKey(alg), ids.New(ids.Reg)
	if _, err := x.s.db.Exec(`INSERT INTO passkeys(reg_id, approver, rp_id, cred_id, cred_id_hash, cose_key, cose_key_hash, alg, aaguid, attestation,
		sign_count, state, created_at) VALUES(?,?,?,?,?,?,?,?,'a',x'00',?,?,?)`, reg, name, rp, k.CredID, sha(string(k.CredID)), k.COSE(),
		sha(string(k.COSE())), alg, n, state, x.clk.at()); err != nil {
		t.Fatal(err)
	}
	return k, reg
}

// write is a pending file.write of x's task to path, with a P from the one builder: a row the phone may approve.
func (x *phoneRig) write(t *testing.T, path string) string {
	t.Helper()
	c := "content of " + path
	return x.storeP(t, "file.write", map[string]any{"path": path, "content": c}, writeBound(map[string]any{"path": path, "content": c}))
}

func (g *gitRig) hOf(id string) (h string) {
	g.s.db.QueryRow(`SELECT h FROM pending WHERE id=?`, id).Scan(&h)
	return h
}

// assertion is k's assertion over row id's H, as a browser makes it on the box's page.
func (x *phoneRig) assertion(id string, k *webauthntest.Key) *webauthntest.Assertion {
	ch, _ := hex.DecodeString(x.hOf(id))
	return k.Assert(tsBox, ch)
}

// send is a's encoding as pending.approve_webauthn of row id on approve.sock, with credential id cred and userHandle
// uh (nil: none): the reply line. An ES256 signature is new at each Encode; sendParts takes one made already.
func (x *phoneRig) send(id string, cred []byte, a *webauthntest.Assertion, uh []byte) string {
	cd, ad, sig := a.Encode()
	return x.sendParts(id, cred, cd, ad, sig, uh)
}

func (x *phoneRig) sendParts(id string, cred, cd, ad, sig, uh []byte) string {
	as := map[string]any{"credentialId": b64url(cred), "authenticatorData": b64url(ad), "clientDataJSON": b64url(cd), "signature": b64url(sig)}
	if uh != nil {
		as["userHandle"] = b64url(uh)
	}
	line, _ := json.Marshal(map[string]any{"op": "pending.approve_webauthn", "id": id, "assertion": as})
	return strings.TrimSuffix(string(x.s.lineFrom(sockApprove, peer{}, line)), "\n")
}

// phone is k's own assertion over row id's H, sent with no userHandle: the reply line.
func (x *phoneRig) phone(id string, k *webauthntest.Key) string {
	return x.send(id, k.CredID, x.assertion(id, k), nil)
}

// get is approve.sock's pending.get of id: the reply line.
func (x *phoneRig) get(id string) string {
	return strings.TrimSuffix(string(x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"pending.get","id":"`+id+`"}`))), "\n")
}

// phoneRun is phone's approval of id by k, then the execution it starts: that execution's reply, as approveWith waits
// for one. A refused approval comes back as its reply line, in error.
func (x *phoneRig) phoneRun(t *testing.T, id string, k *webauthntest.Key) reply {
	t.Helper()
	ch := make(chan reply, 1)
	x.mu.Lock()
	x.waits[id] = ch
	x.mu.Unlock()
	if rep := x.phone(id, k); rep != `{"ok":true}` {
		x.mu.Lock()
		delete(x.waits, id)
		x.mu.Unlock()
		return reply{"ok": false, "error": rep}
	}
	select {
	case r := <-ch:
		return r
	case <-time.After(time.Minute):
		t.Errorf("pending %s: approved on the phone, but its execution never ended", id)
		return reply{"ok": false, "error": "no execution"}
	}
}

// counter is the passkey's sign_count and last_used_at.
func (x *phoneRig) counter(reg string) string {
	var n, used int64
	x.s.db.QueryRow(`SELECT sign_count, coalesce(last_used_at, 0) FROM passkeys WHERE reg_id=?`, reg).Scan(&n, &used)
	return fmt.Sprint(n, " ", used)
}

// alertSum waits up to 5 s for the ALERT records of reason in the chain to count want refused calls, then returns
// their count; the last of them, as JSON, in last.
func (x *phoneRig) alertSum(reason string, want int) (n int, last map[string]any) {
	for i := 0; i < 500; i++ {
		n, last = 0, nil
		for _, l := range strings.Split(x.chain(), "\n") {
			var r struct {
				Type string         `json:"type"`
				Body map[string]any `json:"body"`
			}
			if json.Unmarshal([]byte(l), &r) == nil && r.Type == "ALERT" && r.Body["reason"] == reason {
				c, _ := r.Body["count"].(float64)
				n, last = n+int(c), r.Body
			}
		}
		if n >= want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return n, last
}

// flushed is every ALERT count the throttle holds, sent: the fake clock a minute on, then flushApprove.
func (x *phoneRig) flushed() {
	x.clk.add(60_000)
	x.s.flushApprove()
}

// settles is the fixed alerts of phone-approved rows that the settles queued in rootd.db's outbox, oldest first.
func (x *phoneRig) settles() []string {
	rows, err := x.s.db.Query(`SELECT msg FROM alert_outbox WHERE title='agentbox: phone approval' ORDER BY id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var m string
		rows.Scan(&m)
		out = append(out, m)
	}
	return out
}

// word is a reply line's fixed word: ok, or its reason.
func word(line string) string {
	var r map[string]any
	if json.Unmarshal([]byte(line), &r) != nil {
		return "unreadable"
	}
	if r["ok"] == true {
		return "ok"
	}
	return fmt.Sprint(r["reason"])
}

// #25: a confirmed passkey's assertion over the row's own H approves a phone-eligible row, ES256 and EdDSA alike, with
// or without its approver's userHandle. The reply at commit is {"ok":true}. The row is approved by
// <approver>:pk:<credIdHash>, with the assertion's parts but the credential id as its sig and its nonce used once; the
// passkey's counter and last_used_at move with it; the effect runs once after it, the INTENT names the signer and the
// sig, and the settle queues one fixed alert for the phone. The same assertion again is approval_stale.
func TestPhoneApprove(t *testing.T) {
	x := newPhoneRig(t)
	for i, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k, reg := x.confirmed(t, "boxadmin", x.key, alg)
		id := x.write(t, fmt.Sprint("/srv/claude/a", i))
		var uh []byte
		if i == 1 {
			uh = userHandle("boxadmin")
		}
		a := x.assertion(id, k)
		a.SignCount = 4
		x.clk.add(1000)
		cd, ad, sig := a.Encode()
		ch := make(chan reply, 1)
		x.mu.Lock()
		x.waits[id] = ch
		x.mu.Unlock()
		if rep := x.sendParts(id, k.CredID, cd, ad, sig, uh); rep != `{"ok":true}` {
			t.Fatalf("alg %d: %s", alg, rep)
		}
		ex := <-ch
		var st, signer, sigCol string
		var at int64
		x.s.db.QueryRow(`SELECT state, signer, sig, approved_at FROM pending WHERE id=?`, id).Scan(&st, &signer, &sigCol, &at)
		want := map[string]string{"kind": "webauthn", "authenticatorData": b64url(ad), "clientDataJSON": b64url(cd), "signature": b64url(sig)}
		if uh != nil {
			want["userHandle"] = b64url(uh)
		}
		var got map[string]string
		json.Unmarshal([]byte(sigCol), &got)
		if ex["state"] != "executed" || st != "executed" || signer != "boxadmin:pk:"+sha(string(k.CredID)) || fmt.Sprint(got) != fmt.Sprint(want) ||
			at != x.clk.at() || x.ran.Load() != int32(i+1) || x.intents(id) != 1 {
			t.Errorf("alg %d: run %v; row %s %s %s at %d (now %d); %d effects, %d INTENTs", alg, ex, st, signer, sigCol, at, x.clk.at(), x.ran.Load(), x.intents(id))
		}
		if c := x.counter(reg); c != fmt.Sprint(4, " ", x.clk.at()) {
			t.Errorf("alg %d: the passkey's counter and last use: %s", alg, c)
		}
		intent := x.records(1, "INTENT", `"opId":"`+id+`"`)
		if len(intent) != 1 || !strings.Contains(intent[0], `"signer":"`+signer+`"`) || !strings.Contains(intent[0], `"kind":"webauthn"`) ||
			!strings.Contains(intent[0], `"signature":"`+b64url(sig)+`"`) {
			t.Errorf("alg %d: the INTENT: %v", alg, intent)
		}
		if s := x.settles(); len(s) != i+1 || s[i] != "file.write "+id+": executed" {
			t.Errorf("alg %d: the phone's settle alerts: %q", alg, s)
		}
		if rep := x.sendParts(id, k.CredID, cd, ad, sig, uh); rep != `{"ok":false,"reason":"approval_stale"}` {
			t.Errorf("alg %d: the same assertion again: %s", alg, rep)
		}
	}
	// an SSH approval's settle sends no phone alert
	id := x.write(t, "/srv/claude/ssh")
	if rep := x.approve(t, id); rep["state"] != "executed" || len(x.settles()) != 2 {
		t.Errorf("an SSH approval: %v, settle alerts %q", rep, x.settles())
	}
}

// #25: every check of an assertion, for ES256 and EdDSA. Only https://<box> passes: not :443, a trailing /, /x, upper
// case, http, :8443, an app's :10001 or its Service, another name or a second origin key; and only a webauthn.get with
// crossOrigin absent or false and no topOrigin, the challenge of the row's own H, the box's rpIdHash, UP and UV and no
// AT, a signature by the passkey's own key (one flipped byte of it, or another key's, is refused), a credential id of
// the lookup and its approver's userHandle. Each is refused with the row's state, nonce, signer and sig, the passkey's
// counter and last_used_at, the effects and the INTENTs as they were, and the ALERT phone_assertion counts add up to
// the refusals, the first naming its row and check. Then the valid assertion approves the row.
func TestPhoneChecks(t *testing.T) {
	x := newPhoneRig(t)
	x.approver(t, "gate2")
	for i, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k, reg := x.confirmed(t, "boxadmin", x.key, alg)
		id, other := x.write(t, fmt.Sprint("/srv/claude/c", i)), x.write(t, fmt.Sprint("/srv/claude/o", i))
		ch, _ := hex.DecodeString(x.hOf(other))
		edits := []struct {
			name string
			edit func(a *webauthntest.Assertion)
		}{
			{":443", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+tsBox+":443") }},
			{"a trailing /", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+tsBox+"/") }},
			{"/x", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+tsBox+"/x") }},
			{"upper case", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+strings.ToUpper(tsBox)) }},
			{"http", func(a *webauthntest.Assertion) { a.Set("origin", "http://"+tsBox) }},
			{":8443", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+tsBox+":8443") }},
			{":10001", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+tsBox+":10001") }},
			{"an app's Service", func(a *webauthntest.Assertion) { a.Set("origin", "https://claude-web.tail1234.ts.net") }},
			{"another name", func(a *webauthntest.Assertion) { a.Set("origin", "https://other.tail1234.ts.net") }},
			{"a second origin key", func(a *webauthntest.Assertion) {
				a.ClientData = append(a.ClientData, webauthntest.Field{Key: "origin", Value: "https://" + tsBox})
			}},
			{"crossOrigin true", func(a *webauthntest.Assertion) { a.Set("crossOrigin", true) }},
			{"a topOrigin", func(a *webauthntest.Assertion) { a.Set("topOrigin", "https://"+tsBox) }},
			{"webauthn.create", func(a *webauthntest.Assertion) { a.Set("type", "webauthn.create") }},
			{"another row's H", func(a *webauthntest.Assertion) { a.Set("challenge", b64url(ch)) }},
			{"the row's H as hex", func(a *webauthntest.Assertion) { a.Set("challenge", b64url([]byte(x.hOf(id)))) }},
			{"rpIdHash of another name", func(a *webauthntest.Assertion) { a.RPID = "other.tail1234.ts.net" }},
			{"UP clear", func(a *webauthntest.Assertion) { a.Flags &^= webauthn.FlagUP }},
			{"UV clear", func(a *webauthntest.Assertion) { a.Flags &^= webauthn.FlagUV }},
			{"AT set", func(a *webauthntest.Assertion) { a.Flags |= webauthn.FlagAT }},
		}
		before, pk, refusals := x.rowOf(id), x.counter(reg), 0
		refused := func(name, rep string) {
			t.Helper()
			refusals++
			if rep != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before || x.counter(reg) != pk || x.intents(id) != 0 || x.ran.Load() != 0 {
				t.Errorf("alg %d, %s: %s; row %s (was %s), passkey %s (was %s), %d INTENTs, %d effects", alg, name, rep, x.rowOf(id), before,
					x.counter(reg), pk, x.intents(id), x.ran.Load())
			}
		}
		for _, e := range edits {
			a := x.assertion(id, k)
			e.edit(a)
			refused(e.name, x.send(id, k.CredID, a, nil))
		}
		cd, ad, sig := x.assertion(id, k).Encode()
		for _, j := range []int{0, len(sig) / 2, len(sig) - 1} {
			bad := slices.Clone(sig)
			bad[j] ^= 0x01
			refused(fmt.Sprint("signature byte ", j, " flipped"), x.sendParts(id, k.CredID, cd, ad, bad, nil))
		}
		stranger := webauthntest.NewKey(alg)
		refused("another key's signature", x.send(id, k.CredID, x.assertion(id, stranger), nil))
		refused("a credential the lookup doesn't hold", x.phone(id, stranger))
		refused("gate2's userHandle", x.send(id, k.CredID, x.assertion(id, k), userHandle("gate2")))
		x.flushed()
		n, _ := x.alertSum("phone_assertion", (i+1)*refusals)
		if n != (i+1)*refusals {
			t.Errorf("alg %d: the ALERT phone_assertion records count %d refusals, want %d", alg, n, (i+1)*refusals)
		}
		if rep := x.send(id, k.CredID, x.assertion(id, k), userHandle("boxadmin")); rep != `{"ok":true}` {
			t.Errorf("alg %d: then the valid assertion: %s", alg, rep)
		}
		x.wait()
		x.ran.Store(0)
	}
	// each ALERT goes out on a goroutine of its own, so the first can land after the later ones' count
	if len(x.records(1, "ALERT", `"check":"origin"`, `"count":1,`, `"id":"pnd_`, `"reason":"phone_assertion"`)) == 0 {
		t.Errorf("no ALERT phone_assertion names the first refusal's row and check: %v", x.records(1, "ALERT", `"reason":"phone_assertion"`))
	}
}

// #25: only a passkey of the lookup may approve: one in probation, contested or discarded, a revoked one, one of a
// removed approver or of an approver with phone_allowed 0, and one for another box name are each refused, with the
// row as it was and an ALERT phone_assertion naming check credential; none is in pending.get's allow, which lists the
// lookup's alone. A credential in probation approves once its approver confirms it.
func TestPhoneCredentialStates(t *testing.T) {
	x := newPhoneRig(t)
	for _, n := range []string{"removed", "nophone"} {
		x.approver(t, n)
	}
	id := x.write(t, "/srv/claude/s")
	good, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgEdDSA)
	ks := map[string]*webauthntest.Key{}
	for _, st := range []string{"probation", "contested", "discarded"} {
		ks[st], _ = x.stored(t, "boxadmin", tsBox, st, webauthn.AlgES256, 0)
	}
	var reg string
	ks["revoked"], reg = x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	if rep := x.admin("passkey.revoke", map[string]any{"id": reg}); rep["ok"] != true {
		t.Fatalf("revoke: %v", rep)
	}
	ks["of a removed approver"], _ = x.stored(t, "removed", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	if rep := x.remove("removed"); rep["ok"] != true {
		t.Fatalf("approver.remove: %v", rep)
	}
	ks["of an approver with phone_allowed 0"], _ = x.stored(t, "nophone", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	x.s.db.Exec(`UPDATE approvers SET phone_allowed=0 WHERE name='nophone'`)
	ks["for another box name, as one made before a rename"], _ = x.stored(t, "boxadmin", "other.tail1234.ts.net", "confirmed", webauthn.AlgEdDSA, 0)
	var r map[string]any
	if json.Unmarshal([]byte(x.get(id)), &r); fmt.Sprint(r["allow"]) != "["+b64url(good.CredID)+"]" {
		t.Errorf("pending.get's allow: %v, want only the confirmed passkey's id", r["allow"])
	}
	before := x.rowOf(id)
	for _, name := range slices.Sorted(maps.Keys(ks)) {
		if rep := x.phone(id, ks[name]); rep != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before {
			t.Errorf("a passkey %s: %s, row %s (was %s)", name, rep, x.rowOf(id), before)
		}
	}
	x.flushed()
	if n, last := x.alertSum("phone_assertion", len(ks)); n != len(ks) {
		t.Errorf("the ALERT phone_assertion records count %d refusals, want %d (last %v)", n, len(ks), last)
	}
	if first := x.records(1, "ALERT", `"check":"credential"`); len(first) != 1 || !strings.Contains(first[0], `"credIdHash":"`) {
		t.Errorf("the first ALERT phone_assertion: %v", first)
	}
	// probation, then confirmed through the CLI: it approves
	preg, pk := x.probation(t, "boxadmin", webauthn.AlgES256)
	if rep := x.phone(id, pk); rep != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before {
		t.Errorf("a passkey in probation: %s", rep)
	}
	cid, _ := x.confirmP(t, preg)
	if rep := x.approve(t, cid); rep["state"] != "executed" {
		t.Fatalf("its confirm: %v", rep)
	}
	if rep := x.phoneRun(t, id, pk); rep["state"] != "executed" || x.ran.Load() != 1 {
		t.Errorf("once confirmed: %v, %d effects", rep, x.ran.Load())
	}
}

// #25: the signature counter moves in the approval's transaction. A count must rise, unless it and the stored one are
// both 0, as synced passkeys keep them: from 0, 0 approves and 5 approves; then 5, 3 and 0 are each refused with the
// row and the counter as they were; then 6 approves. A passkey that registered with 10 is refused at 0. The first
// refusal's ALERT passkey_counter and ntfy alert go out at once; the ALERTs after it count the rest, at most one a
// minute, with one ntfy alert an hour. An assertion held back for a row still pending, replayed 40 times once the
// counter passed it, is refused each time and leaves the row pending, with no more records or alerts than that (#641).
func TestPhoneCounter(t *testing.T) {
	x := newPhoneRig(t)
	x.s.reqs.Lock() // no runner: each approved row stays approved
	defer x.s.reqs.Unlock()
	k, reg := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	n := 0
	try := func(count uint32, want string) {
		t.Helper()
		n++
		id := x.write(t, fmt.Sprint("/srv/claude/n", n))
		before, pk := x.rowOf(id), x.counter(reg)
		a := x.assertion(id, k)
		a.SignCount = count
		x.clk.add(10)
		rep := x.send(id, k.CredID, a, nil)
		switch {
		case rep != want:
			t.Errorf("counter %d (passkey at %s): %s, want %s", count, pk, rep, want)
		case want == `{"ok":true}` && x.counter(reg) != fmt.Sprint(count, " ", x.clk.at()):
			t.Errorf("counter %d: the passkey's counter and last use are %s", count, x.counter(reg))
		case want != `{"ok":true}` && (x.rowOf(id) != before || x.counter(reg) != pk):
			t.Errorf("counter %d refused, but the row is %s (was %s) and the passkey %s (was %s)", count, x.rowOf(id), before, x.counter(reg), pk)
		}
	}
	ok, refused := `{"ok":true}`, `{"ok":false,"reason":"refused"}`
	try(0, ok)
	try(0, ok)
	try(5, ok)
	try(5, refused)
	try(3, refused)
	try(0, refused)
	try(6, ok)
	k10, _ := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgES256, 10)
	id := x.write(t, "/srv/claude/k10")
	if rep := x.phone(id, k10); rep != refused {
		t.Errorf("a passkey registered at 10, signing 0: %s", rep)
	}
	ntfy := func() (n int) {
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, a := range x.alerts {
			if strings.HasPrefix(a, "agentbox: passkey counter: ") {
				n++
			}
		}
		return n
	}
	recs := x.records(1, "ALERT", `"reason":"passkey_counter"`)
	if len(recs) != 1 || !strings.Contains(recs[0], `"signCount":5`) || !strings.Contains(recs[0], `"stored":5`) || !strings.Contains(recs[0], `"regId":"`+reg+`"`) ||
		!strings.Contains(recs[0], `"count":1`) || ntfy() != 1 {
		t.Errorf("the first ALERT passkey_counter %v, and %d ntfy alerts", recs, ntfy())
	}
	x.flushed()
	if sum, _ := x.alertSum("passkey_counter", 4); sum != 4 || len(x.records(2, "ALERT", `"reason":"passkey_counter"`)) != 2 || ntfy() != 1 {
		t.Errorf("the ALERT passkey_counter records count %d refusals in %d records, with %d ntfy alerts; want 4 in 2, and 1",
			sum, len(x.records(2, "ALERT", `"reason":"passkey_counter"`)), ntfy())
	}
	// a held assertion: made for a row, kept back while the passkey approves another, then replayed 40 times
	held, after := x.write(t, "/srv/claude/held"), x.write(t, "/srv/claude/after")
	a, b := x.assertion(held, k), x.assertion(after, k)
	a.SignCount, b.SignCount = 7, 8
	if rep := x.send(after, k.CredID, b, nil); rep != ok {
		t.Fatalf("the approval after the held one: %s", rep)
	}
	before, pk := x.rowOf(held), x.counter(reg)
	for i := 0; i < 40; i++ {
		x.clk.add(10)
		if rep := x.send(held, k.CredID, a, nil); rep != refused {
			t.Fatalf("replay %d: %s", i, rep)
		}
	}
	x.flushed()
	sum, _ := x.alertSum("passkey_counter", 44)
	if recs := x.records(3, "ALERT", `"reason":"passkey_counter"`); sum != 44 || len(recs) != 3 || ntfy() != 1 || x.rowOf(held) != before || x.counter(reg) != pk {
		t.Errorf("40 replays: %d refusals counted in %d records, %d ntfy alerts, the row %s (was %s), the passkey %s (was %s)", sum, len(recs), ntfy(),
			x.rowOf(held), before, x.counter(reg), pk)
	}
}

// #25, PLAN-G7 through the phone (#350 owns it): an approved row, an expired one and a denied one are each
// approval_stale through the phone and through an SSH signature, and neither approves it. A row approved on the phone
// is approval_stale to an SSH signature too, and one an SSH signature approved to the phone. Neither path changes the
// row, but the SSH one ends a pending row past its P's expiresAt expired first, as approve's time rule does.
func TestPhoneStale(t *testing.T) {
	x := newPhoneRig(t)
	k, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgES256)
	x.s.reqs.Lock() // no runner: each approved row stays approved
	defer x.s.reqs.Unlock()
	stale := func(what, id string) {
		t.Helper()
		before := x.rowOf(id)
		if rep := x.phone(id, k); rep != `{"ok":false,"reason":"approval_stale"}` || x.rowOf(id) != before {
			t.Errorf("%s, through the phone: %s, row %s (was %s)", what, rep, x.rowOf(id), before)
		}
		if rep := x.approveOnly(t, x.key, id); rep["reason"] != "approval_stale" || x.rowOf(id) != before && !strings.HasPrefix(x.rowOf(id), "expired ASK_EXPIRED") {
			t.Errorf("%s, through an SSH signature: %v, row %s (was %s)", what, rep, x.rowOf(id), before)
		}
	}
	ssh := x.write(t, "/srv/claude/ssh")
	if rep := x.approveOnly(t, x.key, ssh); rep["ok"] != true {
		t.Fatal(rep)
	}
	stale("a row an SSH signature approved", ssh)
	ph := x.write(t, "/srv/claude/phone")
	if rep := x.phone(ph, k); rep != `{"ok":true}` {
		t.Fatal(rep)
	}
	stale("a row the phone approved", ph)
	den := x.write(t, "/srv/claude/denied")
	x.s.pendingAdmin(request{Op: "pending.deny", ID: den}, "boxadmin:admin")
	stale("a denied row", den)
	exp := x.write(t, "/srv/claude/expired")
	x.clk.set(x.pOf(t, exp).ExpiresAt)
	stale("a row at its P's expiresAt", exp)
	if st, why := x.state(exp); st != "expired" || why != "ASK_EXPIRED" {
		t.Fatalf("the SSH approval's time rule left it %s %s", st, why)
	}
	stale("an expired row", exp)
}

// #25: approve.sock's pending.get answers exactly {ok, id, p, h, plaintext, related, rpId, allow} for a pending,
// phone-eligible row: p is P's bytes, h their SHA-256, plaintext its texts, rpId the box and allow the confirmed
// passkeys' ids. Anything else is one not_found, byte for byte: an unknown id, a row approved, denied or at its P's
// expiresAt, a human-started P, a row the phone may not approve, a P that no longer loads, and any row while the phone
// path is off. (A malformed id never decodes: bad_request, TestApproveDecode.)
func TestPhoneGet(t *testing.T) {
	x := newPhoneRig(t)
	k, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgEdDSA)
	x.stored(t, "boxadmin", tsBox, "probation", webauthn.AlgES256, 0)
	id := x.write(t, "/srv/claude/g")
	var r map[string]any
	if err := json.Unmarshal([]byte(x.get(id)), &r); err != nil {
		t.Fatal(err)
	}
	var op, h string
	x.s.db.QueryRow(`SELECT op, h FROM pending WHERE id=?`, id).Scan(&op, &h)
	keys := slices.Sorted(maps.Keys(r))
	if fmt.Sprint(keys) != "[allow h id label ok p plaintext related rpId tainted]" || r["label"] != nil || r["tainted"] != false || r["ok"] != true || r["id"] != id || r["p"] != op || r["h"] != h ||
		approval.HashHex([]byte(op)) != h || fmt.Sprint(r["plaintext"]) != "map[content:content of /srv/claude/g diff:content of /srv/claude/g]" || r["related"] != false ||
		r["rpId"] != tsBox || fmt.Sprint(r["allow"]) != "["+b64url(k.CredID)+"]" {
		t.Fatalf("pending.get: %v", r)
	}
	notFound := `{"ok":false,"reason":"not_found"}`
	approved, denied, late, edited := x.write(t, "/srv/claude/a"), x.write(t, "/srv/claude/d"), x.write(t, "/srv/claude/l"), x.write(t, "/srv/claude/e")
	moveTo(t, x.s.db, approved, "approved")
	moveTo(t, x.s.db, denied, "denied")
	x.s.db.Exec(`UPDATE pending SET h=? WHERE id=?`, sha("other"), edited)
	human, _ := x.addP(t, "carol")
	push := x.storeP(t, "repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA},
		with(ghBound, "remoteUrl", "https://github.com/acme/app", "ghNodeId", "R_1", "ref", "refs/heads/agent/claude/x", "oid", oidA))
	for name, row := range map[string]string{"an unknown id": ids.New(ids.Pending), "an approved row": approved, "a denied row": denied, "a human-started P": human, "a repo.push": push, "a P that doesn't load": edited} {
		if got := x.get(row); got != notFound {
			t.Errorf("%s: %s", name, got)
		}
	}
	x.clk.set(x.pOf(t, late).ExpiresAt)
	if got := x.get(late); got != notFound {
		t.Errorf("a row at its P's expiresAt: %s", got)
	}
	x.clk.set(time.Now().UnixMilli())
	x.serve(t, false)
	if got := x.get(id); got != notFound {
		t.Errorf("the phone path off: %s", got)
	}
}

// #25: while the phone path is not ready, off or bad (a second handler on :443), pending.get is not_found and
// pending.approve_webauthn refused, with the row as it was and no ALERT of the phone's; an SSH signature still approves
// it.
func TestPhoneNotReady(t *testing.T) {
	x := newPhoneRig(t)
	k, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgES256)
	for name, serve := range map[string][]byte{"off": []byte("{}"),
		"a second :443 handler": tsServeJSON(func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:43100"}
		})} {
		if err := os.WriteFile(filepath.Join(x.dir, "serve.json"), serve, 0o644); err != nil {
			t.Fatal(err)
		}
		id := x.write(t, "/srv/claude/"+strings.ReplaceAll(name, " ", "-"))
		before := x.rowOf(id)
		if g, a := x.get(id), x.phone(id, k); g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before {
			t.Errorf("%s: pending.get %s, approve %s, row %s (was %s)", name, g, a, x.rowOf(id), before)
		}
		if rep := x.approve(t, id); rep["state"] != "executed" {
			t.Errorf("%s: an SSH signature: %v", name, rep)
		}
	}
	x.flushed()
	if n, _ := x.alertSum("phone_assertion", 0); n != 0 {
		t.Errorf("%d ALERT phone_assertion counts", n)
	}
	if n, _ := x.alertSum("phone_ineligible", 0); n != 0 {
		t.Errorf("%d ALERT phone_ineligible counts", n)
	}
}

// #25: the claim's signerLive takes a passkey signer only while its passkey and approver pass the lookup on a ready
// phone path. A row the phone approved, held before its claim, then refused STALE:signer_revoked with no INTENT and no
// effect, when since the approval: its passkey's revoked_at was written directly, its approver's was, its approver's
// phone_allowed is 0, or the phone path is off; each settle sends the phone its alert. PLAN-G8's passkey half: a
// passkey.revoke while the runner holds leaves the row denied STALE:signer_revoked with no INTENT, and the released
// runner claims nothing. With nothing changed, the held row runs once.
func TestPhoneClaim(t *testing.T) {
	x := newPhoneRig(t)
	x.approver(t, "gate2")
	held := func(what string, k *webauthntest.Key, change func()) string {
		t.Helper()
		id := x.write(t, "/srv/claude/"+strings.ReplaceAll(what, " ", "-"))
		x.s.reqs.Lock() // no runner: the claim below is the test's
		rep := x.phone(id, k)
		x.s.reqs.Unlock()
		if rep != `{"ok":true}` {
			t.Fatalf("%s: the approval: %s", what, rep)
		}
		change()
		return id
	}
	refused := func(what, id string) {
		t.Helper()
		if rep := x.s.execute(id); rep["state"] != "refused" || rep["reason"] != "STALE:signer_revoked" || x.intents(id) != 0 || x.ran.Load() != 0 {
			t.Errorf("%s: the claim %v, %d INTENTs, %d effects", what, rep, x.intents(id), x.ran.Load())
		}
		if s := x.settles(); len(s) == 0 || s[len(s)-1] != "file.write "+id+": refused" {
			t.Errorf("%s: the phone's settle alerts %q", what, s)
		}
	}
	k1, r1 := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	refused("a passkey revoked directly", held("revoked", k1, func() { x.s.db.Exec(`UPDATE passkeys SET revoked_at=1 WHERE reg_id=?`, r1) }))
	k2, _ := x.stored(t, "gate2", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	refused("its approver revoked directly", held("approver", k2, func() { x.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gate2'`) }))
	k3, _ := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgES256, 0)
	refused("phone_allowed 0", held("nophone", k3, func() { x.s.db.Exec(`UPDATE approvers SET phone_allowed=0 WHERE name='boxadmin'`) }))
	x.s.db.Exec(`UPDATE approvers SET phone_allowed=1 WHERE name='boxadmin'`)
	refused("the phone path off", held("off", k3, func() { x.serve(t, false) }))
	x.serve(t, true)
	ok := held("live", k3, func() {})
	if rep := x.s.execute(ok); rep["state"] != "executed" || x.ran.Load() != 1 || x.intents(ok) != 1 {
		t.Fatalf("a live passkey's row: %v, %d effects", rep, x.ran.Load())
	}
	// PLAN-G8, the passkey half: the runner held before its claim (AGENTBOX_TEST_CLAIM_HOLD), then passkey.revoke
	k4, r4 := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	release := x.hold(t)
	id := x.write(t, "/srv/claude/g8")
	ch := make(chan reply, 1)
	x.mu.Lock()
	x.waits[id] = ch
	x.mu.Unlock()
	if rep := x.phone(id, k4); rep != `{"ok":true}` {
		t.Fatal(rep)
	}
	if rep := x.admin("passkey.revoke", map[string]any{"id": r4}); fmt.Sprint(rep) != "map[denied:1 id:"+r4+" ok:true]" {
		t.Errorf("passkey.revoke of the held approval's passkey: %v", rep)
	}
	release()
	if rep := <-ch; rep["state"] != "denied" {
		t.Errorf("the released runner: %v", rep)
	}
	if st, why := x.state(id); st != "denied" || why != "STALE:signer_revoked" || x.intents(id) != 0 || x.ran.Load() != 1 {
		t.Errorf("PLAN-G8: the row %s %s, %d INTENTs, %d effects", st, why, x.intents(id), x.ran.Load())
	}
	if s := x.settles(); s[len(s)-1] != "file.write "+id+": denied" {
		t.Errorf("the revoked row's settle alert: %q", s)
	}
}

// #25: races. A phone approval and an SSH signature of one row at once approve it once: one ok, the other
// approval_stale, one nonce. 200 phone approvals each racing a passkey.revoke of their passkey, and 200 each racing an
// approver.remove of their passkey's approver, spread over a phone approval's time, leave no row approved by a revoked
// signer: each ends pending (the revocation first) or denied STALE:signer_revoked (the approval first).
func TestPhoneRaces(t *testing.T) {
	x := newPhoneRig(t)
	x.s.reqs.Lock() // no runner: what the races leave stays
	defer x.s.reqs.Unlock()
	k, _ := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	for i := range 20 {
		id := x.write(t, fmt.Sprint("/srv/claude/r", i))
		sig := x.sign(t, x.key, id, approval.Namespace)
		var phone string
		var ssh reply
		var wg sync.WaitGroup
		wg.Go(func() { phone = x.phone(id, k) })
		wg.Go(func() { ssh = x.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: sig}, "") })
		wg.Wait()
		var used int
		x.s.db.QueryRow(`SELECT count(*) FROM used_nonces WHERE nonce=?`, x.pOf(t, id).Nonce).Scan(&used)
		if (phone == `{"ok":true}`) == (ssh["ok"] == true) || phone != `{"ok":true}` && phone != `{"ok":false,"reason":"approval_stale"}` ||
			ssh["ok"] != true && ssh["reason"] != "approval_stale" || used != 1 {
			t.Errorf("round %d: the phone %s, the SSH signature %v, %d nonces", i, phone, ssh, used)
		}
	}
	// a phone approval's time alone, which the revocations below spread over, so each goes first in some rounds
	id := x.write(t, "/srv/claude/alone")
	start := time.Now()
	if rep := x.phone(id, k); rep != `{"ok":true}` {
		t.Fatal(rep)
	}
	took := time.Since(start)
	var mu sync.Mutex
	seen := map[string]int{}
	race := func(what string, i int, id string, k *webauthntest.Key, revoke func() reply) {
		var phone string
		var rv reply
		var wg sync.WaitGroup
		wg.Go(func() { phone = x.phone(id, k) })
		wg.Go(func() { time.Sleep(time.Duration(i%25) * took / 16); rv = revoke() })
		wg.Wait()
		st, why := x.state(id)
		mu.Lock()
		seen[what+": "+st+" "+why]++
		mu.Unlock()
		if rv["ok"] != true || !(st == "pending" && phone == `{"ok":false,"reason":"refused"}`) && !(st == "denied" && why == "STALE:signer_revoked" && phone == `{"ok":true}`) {
			t.Errorf("%s, round %d: the phone %s, the revocation %v, the row %s %s", what, i, phone, rv, st, why)
		}
	}
	// the rounds run 10 at a time, each on its own row, passkey and approver
	for w := 0; w < 200; w += 10 {
		var wave sync.WaitGroup
		for i := w; i < w+10; i++ {
			k, reg := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
			pid := x.write(t, fmt.Sprint("/srv/claude/p", i))
			name := fmt.Sprint("a", i)
			x.approver(t, name)
			k2, _ := x.stored(t, name, tsBox, "confirmed", webauthn.AlgEdDSA, 0)
			aid := x.write(t, fmt.Sprint("/srv/claude/a", i))
			wave.Go(func() {
				race("passkey.revoke", i, pid, k, func() reply { return x.admin("passkey.revoke", map[string]any{"id": reg}) })
			})
			wave.Go(func() { race("approver.remove", i, aid, k2, func() reply { return x.remove(name) }) })
		}
		wave.Wait()
	}
	var left int
	x.s.db.QueryRow(`SELECT count(*) FROM pending WHERE state='approved' AND signer LIKE '%:pk:%' AND (signer IN (SELECT p.approver || ':pk:' || p.cred_id_hash
		FROM passkeys p WHERE p.revoked_at IS NOT NULL) OR substr(signer, 1, instr(signer, ':') - 1) IN (SELECT name FROM approvers WHERE revoked_at IS NOT NULL))`).Scan(&left)
	if left != 0 {
		t.Errorf("%d rows are approved by a revoked signer", left)
	}
	// which order each round took depends on the host's load; TestPhoneApproveTx pins both
	t.Logf("a phone approval takes %v alone; outcomes: %v", took, seen)
}

// #25: the approval transaction reads the lookup itself. A passkey's approval whose passkey was revoked, whose
// approver was revoked or has phone_allowed 0, or whose lookup is for another box name since its assertion passed, is
// refused in approve's own transaction, with the row as it was; with no pk, a passkey signer is never live. A phone
// approval held before its claim, then its approver removed, ends denied STALE:signer_revoked, as one by its passkey
// revoked does (TestPhoneClaim).
func TestPhoneApproveTx(t *testing.T) {
	x := newPhoneRig(t)
	x.approver(t, "gate2")
	x.s.reqs.Lock() // no runner: each approved row stays approved
	defer x.s.reqs.Unlock()
	for name, edit := range map[string]func(reg string) *pkUse{
		"its passkey revoked": func(reg string) *pkUse {
			x.s.db.Exec(`UPDATE passkeys SET revoked_at=1 WHERE reg_id=?`, reg)
			return &pkUse{box: tsBox, reg: reg}
		},
		"its approver revoked": func(reg string) *pkUse {
			x.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gate2'`)
			return &pkUse{box: tsBox, reg: reg}
		},
		"phone_allowed 0": func(reg string) *pkUse {
			x.s.db.Exec(`UPDATE approvers SET phone_allowed=0 WHERE name='boxadmin'`)
			return &pkUse{box: tsBox, reg: reg}
		},
		"the lookup for another name": func(reg string) *pkUse { return &pkUse{box: "other.tail1234.ts.net", reg: reg} },
		"no pk":                       func(string) *pkUse { return nil },
	} {
		approver := "boxadmin"
		if name == "its approver revoked" {
			approver = "gate2"
		}
		k, reg := x.stored(t, approver, tsBox, "confirmed", webauthn.AlgEdDSA, 0)
		id := x.write(t, "/srv/claude/"+strings.ReplaceAll(name, " ", "-"))
		before := x.rowOf(id)
		if rep := x.s.approve(id, x.hOf(id), approver+":pk:"+sha(string(k.CredID)), `{"kind":"webauthn","signature":"x"}`, edit(reg)); fmt.Sprint(rep) != "map[ok:false reason:refused]" ||
			x.rowOf(id) != before || x.counter(reg) != "0 0" {
			t.Errorf("%s: %v, row %s (was %s), passkey %s", name, rep, x.rowOf(id), before, x.counter(reg))
		}
		x.s.db.Exec(`UPDATE approvers SET phone_allowed=1 WHERE name='boxadmin'`)
	}
	x.approver(t, "gate3")
	k, _ := x.stored(t, "gate3", tsBox, "confirmed", webauthn.AlgES256, 0)
	id := x.write(t, "/srv/claude/removed")
	if rep := x.phone(id, k); rep != `{"ok":true}` {
		t.Fatal(rep)
	}
	if rep := x.remove("gate3"); fmt.Sprint(rep["denied"]) != "1" {
		t.Errorf("approver.remove after a held phone approval: %v", rep)
	}
	if st, why := x.state(id); st != "denied" || why != "STALE:signer_revoked" || x.intents(id) != 0 {
		t.Errorf("the row: %s %s, %d INTENTs", st, why, x.intents(id))
	}
}

// #25: an ask's ntfy push carries https://<box>/#<pending id> as its Click only for a phone-eligible row while the
// phone path is ready and some passkey may approve: a tainted file.write's, which is cli_or_phone, once a passkey is
// confirmed. Not before one is, not while the path is off, and never for a gh.pr.comment, which is cli.
func TestPhoneViewLink(t *testing.T) {
	x := newPhoneRig(t)
	t2 := x.startTaskID(t)
	for _, task := range []string{x.task, t2} {
		x.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "test"})
	}
	ask := func(task, op string, args map[string]any) (ops.Denial, string) {
		t.Helper()
		d := denialOf(t, op, args, x.opIn(task, op, args))
		x.mu.Lock()
		defer x.mu.Unlock()
		if d.Code != "NEEDS_SIGNATURE" || len(x.clicks) == 0 {
			t.Fatalf("%s: %s, %d alerts", op, d.JSON(), len(x.clicks))
		}
		return d, x.clicks[len(x.clicks)-1]
	}
	w := func(p string) map[string]any { return map[string]any{"path": p, "content": "c"} }
	if d, click := ask(x.task, "file.write", w("/srv/claude/v1")); d.Channel != "cli_or_phone" || click != "" {
		t.Errorf("no passkey confirmed yet: channel %s, click %q", d.Channel, click)
	}
	x.confirmed(t, "boxadmin", x.key, webauthn.AlgEdDSA)
	if d, click := ask(x.task, "file.write", w("/srv/claude/v2")); click != "https://"+tsBox+"/#"+d.ID {
		t.Errorf("a passkey confirmed: click %q", click)
	}
	// a re-pend's or re-offer's alert, queued in the transaction that makes its row (notifyTx, #636), has the link
	// too, from the base read before the transaction; the row is marked notified there
	t3 := x.startTaskID(t)
	x.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + t3, "source": "test"})
	d, _ := ask(t3, "file.write", w("/srv/claude/v5"))
	x.s.db.Exec(`UPDATE pending SET notified=0 WHERE id=?`, d.ID)
	base := x.s.viewBase() // before the transaction: it reads rootd.db, whose one connection the transaction holds
	tx, err := x.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	x.s.notifyTx(tx, d.ID, base, "agentbox: ask from claude", "notifyTx "+d.ID)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var click string
	var notified bool
	x.s.db.QueryRow(`SELECT click FROM alert_outbox WHERE msg=?`, "notifyTx "+d.ID).Scan(&click)
	x.s.db.QueryRow(`SELECT notified FROM pending WHERE id=?`, d.ID).Scan(&notified)
	if click != "https://"+tsBox+"/#"+d.ID || !notified {
		t.Errorf("notifyTx: click %q, notified %v", click, notified)
	}
	x.serve(t, false)
	if _, click := ask(x.task, "file.write", w("/srv/claude/v3")); click != "" {
		t.Errorf("the phone path off: click %q", click)
	}
	x.serve(t, true)
	if d, click := ask(t2, "gh.pr.comment", map[string]any{"remote": "origin", "number": 3, "body": "b"}); d.Channel != "cli" || click != "" {
		t.Errorf("a gh.pr.comment: channel %s, click %q", d.Channel, click)
	}
}

// kindValue is a value of each kind a template binds (#737), for rows no binder makes.
var kindValue = map[ops.Kind]any{
	ops.KindRemote: "origin", ops.KindIdent: "x", ops.KindNumber: json.Number("1"), ops.KindCount: json.Number("0"), ops.KindDigest: sha("x"),
	ops.KindRef: "refs/heads/agent/claude/x", ops.KindOID: strings.Repeat("a", 40), ops.KindAgent: "claude", ops.KindHost: "x.example",
	ops.KindPort: json.Number("443"), ops.KindPath: "/srv/web/x", ops.KindApp: "web", ops.KindPrevDigest: "absent",
	ops.KindTask: "task_01JF0000000000000000000000", ops.KindSnapshot: "snap_01JF0000000000000000000000", ops.KindBool: true,
	ops.KindSSHKey:      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop",
	ops.KindFingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", ops.KindUnit: "x.service", ops.KindPackages: []any{"xx"},
	ops.KindRelease: "0.7.0", ops.KindExposure: "none", ops.KindHostPorts: []any{}, ops.KindDebs: []any{},
	ops.KindLists:   map[string]any{"ubuntu/resolute": sha("x")},
	ops.KindEntries: []any{map[string]any{"op": "Remv", "package": "xx", "arch": "all", "old": "1", "version": "", "suite": "", "key": ""}},
	// a clear's, a release's and a purge's (#949)
	ops.KindContentID: "snap_01JF0000000000000000000000", ops.KindScope: "agent/claude", ops.KindFactState: "quarantined",
}

// anyRow stores a pending row whose P names op o, as no binder may make it: each required arg a value of its type,
// each of its template's bound inputs a value of its kind, then bound as given, and with agent x's task's ask, else a
// human-started one (no task, the human alone in its chain); b places it in a batch. ok is false for an op no P can
// name: ask.batch, a BatchP, and one with a required drop-class arg or member list, which P never holds.
func (x *phoneRig) anyRow(t *testing.T, o ops.Op, agent bool, bound map[string]any, b *approval.Batch) (string, bool) {
	t.Helper()
	args, plain := map[string]any{}, map[string]string{}
	bound = maps.Clone(bound)
	if bound == nil {
		bound = map[string]any{}
	}
	for _, f := range o.Fields {
		v, ok := kindValue[f.Kind]
		switch _, set := bound[f.Name]; {
		case f.From != ops.FromBound || set:
		case f.Kind == ops.KindText:
			bound[f.Name], plain[f.Name] = hashOf("y"), "y"
		case !ok:
			t.Fatalf("%s: no value of kind %s", o.Name, f.Kind)
		default:
			bound[f.Name] = v
		}
	}
	for _, f := range o.Args {
		switch {
		case f.Opt:
		case f.Audit == ops.Hash:
			args[f.Name], plain[f.Name] = hashOf("x"), "x"
		case f.Audit != ops.Keep:
			return "", false
		default:
			args[f.Name] = map[string]any{"string": "x", "integer": json.Number("1"), "boolean": true, "array": []any{}, "object": map[string]any{}}[f.Type]
		}
	}
	in := pInputs{op: o, agent: "claude", chain: []string{"human:boxadmin"}}
	if agent {
		in.task, in.trace, in.chain = x.task, x.traceOf(x.task), []string{"human:boxadmin", "agent:claude"}
	}
	if err := x.s.fill(&in, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	p := approval.P{Name: o.Name, Args: args, Bound: bound, Agent: in.agent, Task: in.task, Chain: in.chain, Trace: in.trace, TaintEpochs: map[string]int64{},
		FloorVersion: in.version, PolicyDigest: in.policy, UpdatePolicyDigest: in.updatePolicy, Batch: b, AuditHead: in.head, Nonce: in.nonce,
		ExpiresAt: in.expiresAt}
	c, err := p.Canonical()
	if err != nil {
		return "", false
	}
	bb, _ := json.Marshal(bound)
	var batch, idx any
	if b != nil {
		batch, idx = b.ID, b.Idx
	}
	id := ids.New(ids.Pending)
	if _, err := x.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, batch, batch_idx, expires_at, created_at, kind, plaintext)
		VALUES(?,?,'claude',?,?,?,?,'pending','k',?,?,?,?,'ask',?)`, id, in.task, string(c), string(bb), approval.HashHex(c), in.nonce, batch, idx,
		in.expiresAt, time.Now().UnixMilli(), jsonText(plain)); err != nil {
		t.Fatal(err)
	}
	return id, true
}

// #25 PLAN-G3, "A phone attempt at a CLI-only class → refused": every registry op as an agent's row and as a
// human-started one, a workspace.restore of a tainted snapshot, and an ask.batch with its members, through
// approve.sock as approvald calls it: pending.get, then pending.approve_webauthn with a valid assertion over the row's
// H by a confirmed passkey. testdata/phone-eligible.golden pins each answer: only an agent's file.write and clean
// workspace.restore are ok; every other row is not_found and refused, a memory.write's and a memory.forget's too (#949),
// and keeps its state, nonce, signer and sig, with an ALERT phone_ineligible count for each refusal. The rows the registry
// calls reversible are exactly the ones that pass.
func TestPhoneIneligible(t *testing.T) {
	x := newPhoneRig(t)
	k, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgEdDSA)
	x.s.reqs.Lock() // no runner: an approved row stays approved
	defer x.s.reqs.Unlock()
	var lines []string
	refusals := 0
	try := func(name, kind, id string) {
		t.Helper()
		before := x.rowOf(id)
		g, a := x.get(id), x.phone(id, k)
		lines = append(lines, fmt.Sprintf("%s %s: get %s, approve %s", name, kind, word(g), word(a)))
		if a != `{"ok":true}` {
			refusals++
			if g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before {
				t.Errorf("%s %s: get %s, approve %s, row %s (was %s)", name, kind, g, a, x.rowOf(id), before)
			}
		}
	}
	reg := slices.SortedFunc(slices.Values(ops.Registry), func(a, b ops.Op) int { return strings.Compare(a.Name, b.Name) })
	for _, o := range reg {
		for _, agent := range []bool{true, false} {
			kind := map[bool]string{true: "agent", false: "human"}[agent]
			var bound map[string]any
			switch o.Name {
			case "workspace.restore":
				bound = map[string]any{"snapshotTaint": 0}
			case "file.write":
				bound = map[string]any{"previousSha256": sha("old")} // it replaces a file, whose copy it keeps (#28)
			}
			if id, ok := x.anyRow(t, o, agent, bound, nil); ok {
				try(o.Name, kind, id)
			} else {
				lines = append(lines, o.Name+" "+kind+": no P")
			}
		}
	}
	o, _ := ops.Lookup("workspace.restore")
	id, _ := x.anyRow(t, o, true, map[string]any{"snapshotTaint": 1}, nil)
	try(o.Name, "agent, a tainted snapshot", id)
	// a file.write that creates its file keeps no copy, so another write can't revert it: CLI only (#28)
	o, _ = ops.Lookup("file.write")
	id, _ = x.anyRow(t, o, true, map[string]any{"previousSha256": "absent"}, nil)
	try(o.Name, "agent, a creation", id)
	// an ask.batch and its two members, each the P whose H the batch lists
	batch := ids.New(ids.Pending)
	var members []approval.Member
	var mids []string
	for i, name := range []string{"repo.push", "gh.pr.create"} {
		o, _ := ops.Lookup(name)
		id, ok := x.anyRow(t, o, true, nil, &approval.Batch{ID: batch, Idx: int64(i), N: 2})
		if !ok {
			t.Fatalf("no member P of %s", name)
		}
		members, mids = append(members, approval.Member{Idx: int64(i), Name: name, H: x.hOf(id)}), append(mids, id)
	}
	bp := approval.BatchP{Name: "ask.batch", Shape: "push+pr", Remote: "origin", Members: members, Agent: "claude", Task: x.task,
		Chain: []string{"human:boxadmin", "agent:claude"}, Trace: x.traceOf(x.task), AuditHead: approval.Head{Segment: 1, Seq: 1, Hash: sha("h")},
		Nonce: strings.Repeat("ab", 16), ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	c, err := bp.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, plaintext)
		VALUES(?,?,'claude',?,'{}',?,?,'pending','kb',?,1,'{}')`, batch, x.task, string(c), approval.HashHex(c), bp.Nonce, bp.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	try("ask.batch", "batch", batch)
	try("repo.push", "batch member", mids[0])
	try("gh.pr.create", "batch member", mids[1])

	var passed []string
	for _, l := range lines {
		if strings.HasSuffix(l, ": get ok, approve ok") {
			passed = append(passed, strings.TrimSuffix(l, ": get ok, approve ok"))
		}
	}
	var rev []string
	for _, o := range reg {
		if o.Reversible {
			rev = append(rev, o.Name+" agent")
		}
	}
	if !slices.Equal(passed, rev) || len(rev) != 2 {
		t.Errorf("the rows that pass: %q, want the reversible ops' agent rows %q", passed, rev)
	}
	x.flushed()
	if n, _ := x.alertSum("phone_ineligible", refusals); n != refusals {
		t.Errorf("the ALERT phone_ineligible records count %d refusals, want %d", n, refusals)
	}
	golden(t, "testdata/phone-eligible.golden", "# PLAN-G3 (#25): every registry op as an agent's row and a human-started one, then a tainted snapshot's\n"+
		"# restore, an ask.batch and its members, on approve.sock: pending.get, then pending.approve_webauthn with a valid\n"+
		"# assertion by a confirmed passkey. go test ./internal/rootd -run '^TestPhoneIneligible$' -update rewrites it.\n"+strings.Join(lines, "\n")+"\n")
}

// golden compares got with the file at path, which -update rewrites.
func golden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s differs (rerun with -update if the change is meant):\n%s", path, got)
	}
}

// #25 PLAN-G4, "A phone approval of gh.pr.comment or gh.issue.comment → refused", with PLAN-G3's rows as the binders
// and humanP make them: a task's repo.push, gh.pr.comment and gh.issue.comment, and a human's passkey.confirm and
// approver.add. pending.get is not_found and a valid assertion over each row's H refused, the row as it was, with no
// INTENT and no call to agentbox-git's stand-in: GitHub gets no comment. Then an SSH signature approves the push, which
// runs once.
func TestPhoneCLIOnly(t *testing.T) {
	x := newPhoneRig(t)
	k, _ := x.confirmed(t, "boxadmin", x.key, webauthn.AlgES256)
	t2 := x.startTaskID(t)
	rows := map[string]string{}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	rows["repo.push"] = denialOf(t, "repo.push", push, x.op("repo.push", push)).ID
	rows["gh.pr.comment"] = x.comment(t, x.task, 7).ID
	issue := map[string]any{"remote": "origin", "number": 8, "body": "an issue comment"}
	rows["gh.issue.comment"] = denialOf(t, "gh.issue.comment", issue, x.opIn(t2, "gh.issue.comment", issue)).ID
	preg, _ := x.probation(t, "boxadmin", webauthn.AlgEdDSA)
	rows["passkey.confirm"], _ = x.confirmP(t, preg)
	rows["approver.add"], _ = x.addP(t, "carol")
	execs := x.execs()
	for _, name := range slices.Sorted(maps.Keys(rows)) {
		id := rows[name]
		if !ids.Is(ids.Pending, id) {
			t.Fatalf("%s: no pending row", name)
		}
		before := x.rowOf(id)
		if g, a := x.get(id), x.phone(id, k); g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || x.rowOf(id) != before ||
			x.intents(id) != 0 {
			t.Errorf("%s: pending.get %s, approve %s, row %s (was %s), %d INTENTs", name, g, a, x.rowOf(id), before, x.intents(id))
		}
	}
	if x.execs() != execs {
		t.Errorf("agentbox-git got %d exec calls", x.execs()-execs)
	}
	if rep := x.approve(t, rows["repo.push"]); rep["state"] != "executed" || x.execs() != execs+1 || x.intents(rows["repo.push"]) != 1 {
		t.Errorf("then an SSH signature of the push: %v, %d exec calls", rep, x.execs()-execs)
	}
}
