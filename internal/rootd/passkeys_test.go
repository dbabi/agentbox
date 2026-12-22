package rootd

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ntfy"
	"agentbox/internal/ops"
	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"
)

// pkRig is a gitRig whose phone path is ready on tsBox, on a fake clock, with a stand-in approvald stop.
type pkRig struct {
	*gitRig
	clk   *fakeClock
	stops int
	dir   string
}

func newPKRig(t *testing.T) *pkRig {
	t.Helper()
	x := &pkRig{gitRig: newGitRig(t), dir: t.TempDir()}
	saved := ntfy.PhonePath
	t.Cleanup(func() { ntfy.PhonePath = saved })
	ntfy.PhonePath = filepath.Join(x.dir, "phone.json")
	x.s.tsCLI = fakeTailscale(t, x.dir)
	x.serve(t, true)
	x.clk = x.clocked()
	x.s.stopApprovald = func() error { x.stops++; return nil }
	return x
}

// serve makes the stand-in's serve config phone setup's (ready) or empty (off).
func (x *pkRig) serve(t *testing.T, ready bool) {
	b := []byte("{}")
	if ready {
		b = tsServeJSON(nil)
	}
	if err := os.WriteFile(filepath.Join(x.dir, "serve.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (x *pkRig) admin(op string, args map[string]any) reply {
	b, _ := json.Marshal(args)
	return x.s.admin(request{Op: op, Args: b}, peer{uid: uint32(os.Getuid())})
}

// register opens a window for name and returns its id and challenge, read back from the URL it gave.
func (x *pkRig) register(t *testing.T, name string) (string, []byte) {
	t.Helper()
	rep := x.admin("passkey.register", map[string]any{"name": name})
	reg, _ := rep["regId"].(string)
	u, _ := rep["url"].(string)
	frag, _ := strings.CutPrefix(u, "https://"+tsBox+"/#")
	q, err := url.ParseQuery(frag)
	ch, _ := base64.RawURLEncoding.DecodeString(q.Get("c"))
	if rep["ok"] != true || !ids.Is(ids.Reg, reg) || err != nil || q.Get("reg") != reg || len(ch) != 32 || q.Get("n") != name {
		t.Fatalf("passkey.register %s: %v", name, rep)
	}
	return reg, ch
}

// finish sends r's encoding as passkey.finish for reg on approve.sock and returns the reply line.
func (x *pkRig) finish(reg string, r *webauthntest.Registration) string {
	cd, att := r.Encode()
	line, _ := json.Marshal(map[string]any{"op": "passkey.finish", "regId": reg,
		"response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(cd), "attestationObject": base64.RawURLEncoding.EncodeToString(att)}})
	return strings.TrimSuffix(string(x.s.lineFrom(sockApprove, peer{}, line)), "\n")
}

// probation is a credential of name in probation: a window and a good finish.
func (x *pkRig) probation(t *testing.T, name string, alg int64) (string, *webauthntest.Key) {
	t.Helper()
	reg, ch := x.register(t, name)
	k := webauthntest.NewKey(alg)
	if rep := x.finish(reg, k.Register(tsBox, ch)); rep != `{"ok":true,"state":"probation"}` {
		t.Fatalf("finish: %s", rep)
	}
	return reg, k
}

func (x *pkRig) window(reg string) string {
	var st string
	x.s.db.QueryRow(`SELECT state FROM reg_windows WHERE id=?`, reg).Scan(&st)
	return st
}

func (x *pkRig) passkey(reg string) string {
	var st string
	var rev sql.NullInt64
	x.s.db.QueryRow(`SELECT state, revoked_at FROM passkeys WHERE reg_id=?`, reg).Scan(&st, &rev)
	if rev.Valid {
		st += " revoked"
	}
	return st
}

// records waits up to 5 s for n records of typ in the chain whose line holds every one of has, then returns them.
func (x *pkRig) records(n int, typ string, has ...string) []string {
	var out []string
	for i := 0; i < 500; i++ {
		out = out[:0]
		for _, l := range strings.Split(x.chain(), "\n") {
			if strings.Contains(l, `"type":"`+typ+`"`) && !slices.ContainsFunc(has, func(h string) bool { return !strings.Contains(l, h) }) {
				out = append(out, l)
			}
		}
		if len(out) >= n {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return out
}

// #353: passkey.register is an unrevoked approver's, and phone_off unless the phone path is ready. INTENT, then
// approvald's stop, then the end of every older approve.sock connection and open window, then one 120 s window with a
// 32-byte challenge and the approver's user handle; RESULT holds the URL, which ntfy's Click takes. A stop that fails
// opens no window; with auditd refusing the INTENT nothing runs. rootd.db holds one open window at most.
func TestPasskeyRegister(t *testing.T) {
	x := newPKRig(t)
	for name, want := range map[string]string{"nobody-here": "not_found", "Bad": "bad_request", "": "bad_request"} {
		if rep := x.admin("passkey.register", map[string]any{"name": name}); fmt.Sprint(rep) != "map[ok:false reason:"+want+"]" {
			t.Errorf("%q: %v", name, rep)
		}
	}
	x.approver(t, "gone")
	x.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gone'`)
	if rep := x.admin("passkey.register", map[string]any{"name": "gone"}); rep["reason"] != "not_found" {
		t.Errorf("a removed approver: %v", rep)
	}
	x.serve(t, false)
	if rep := x.admin("passkey.register", map[string]any{"name": "boxadmin"}); fmt.Sprint(rep) != "map[ok:false reason:phone_off]" || x.stops != 0 {
		t.Errorf("phone off: %v, %d stops", rep, x.stops)
	}
	x.serve(t, true)
	cli, srv := unixPair(t)
	x.s.approveConns.add(srv, maxApproveConns)
	before := x.alertCount()
	t0 := x.clk.at()
	rep := x.admin("passkey.register", map[string]any{"name": "boxadmin"})
	reg, _ := rep["regId"].(string)
	u, _ := rep["url"].(string)
	var ch, uh []byte
	var exp int64
	x.s.db.QueryRow(`SELECT challenge, user_handle, expires_at FROM reg_windows WHERE id=? AND state='open' AND approver='boxadmin' AND rp_id=?`,
		reg, tsBox).Scan(&ch, &uh, &exp)
	h := sha256.Sum256([]byte("agentbox-approver\x00boxadmin"))
	want := "https://" + tsBox + "/#reg=" + reg + "&c=" + base64.RawURLEncoding.EncodeToString(ch) + "&u=" + base64.RawURLEncoding.EncodeToString(h[:16]) + "&n=boxadmin"
	if rep["ok"] != true || u != want || len(ch) != 32 || string(uh) != string(h[:16]) || exp != t0+120_000 || rep["expiresAt"] != exp || x.stops != 1 {
		t.Fatalf("register: %v; url want %s; window %x %x %d; %d stops", rep, want, ch, uh, exp, x.stops)
	}
	if !ntfy.ClickOK(tsBox, u) || x.alertCount() != before+1 {
		t.Errorf("the URL is no Click ntfy takes, or no alert: %d", x.alertCount()-before)
	}
	cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := cli.Read(make([]byte, 1)); err == nil {
		t.Error("the approve.sock connection from before the register is still open")
	}
	in := x.records(1, "INTENT", `"name":"passkey.register"`, `"args":{"name":"boxadmin"}`, `"origin":"admin"`)
	res := x.records(1, "RESULT", `"status":"executed"`, `"regId":"`+reg+`"`)
	if len(in) != 1 || len(res) != 1 {
		t.Errorf("audit: %q %q", in, res)
	}
	// a second register ends the first window, so one is open at most
	reg2, _ := x.register(t, "boxadmin")
	if x.window(reg) != "expired" || x.window(reg2) != "open" || len(x.records(1, "PASSKEY", `"event":"expired"`, reg)) != 1 {
		t.Errorf("after a second register: %s %s", x.window(reg), x.window(reg2))
	}
	if _, err := x.s.db.Exec(`UPDATE reg_windows SET state='open' WHERE id=?`, reg); err == nil {
		t.Error("rootd.db took a second open window")
	}
	// a stop that fails, and auditd refusing the INTENT, open no window
	x.s.stopApprovald = func() error { return errors.New("still running") }
	if rep := x.admin("passkey.register", map[string]any{"name": "boxadmin"}); rep["ok"] != false || x.window(reg2) != "open" ||
		len(x.records(1, "RESULT", `"status":"failed"`, "still running")) != 1 {
		t.Errorf("a failed stop: %v, %s", rep, x.window(reg2))
	}
	x.s.stopApprovald = func() error { x.stops++; return nil }
	audit := x.s.audit
	x.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			return errors.New("auditd down")
		}
		return audit(r)
	}
	stops := x.stops
	if rep := x.admin("passkey.register", map[string]any{"name": "boxadmin"}); rep["ok"] != false || x.stops != stops || x.window(reg2) != "open" {
		t.Errorf("no INTENT ACK: %v", rep)
	}
	x.s.audit = audit
	// the window's insert needs an unrevoked approver: one removed meanwhile gets none
	x.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gone'`)
	if _, _, _, err := x.s.openWindow("gone", tsBox); err == nil {
		t.Error("a window for a removed approver")
	}
}

// #353: passkey.finish, for both algorithms. The first good finish makes the window's credential, in probation, with
// a PASSKEY record; any later finish is contested, and so is the credential, with one ALERT and one ntfy alert. A
// finish that fails a check closes the window, refused, with the check in a PASSKEY record, and the window takes no
// other. An unknown window, one past its 120 s and a credential id another passkey has are refused or no_window; while
// the phone path is off every finish is refused, and the window waits. Replies hold fixed words only.
func TestPasskeyFinish(t *testing.T) {
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		x := newPKRig(t)
		reg, k := x.probation(t, "boxadmin", alg)
		var credID, cose []byte
		var a, aaguid, st string
		var at int64
		x.s.db.QueryRow(`SELECT cred_id, cose_key, alg, aaguid, state, created_at FROM passkeys WHERE reg_id=?`, reg).Scan(&credID, &cose, &a, &aaguid, &st, &at)
		if string(credID) != string(k.CredID) || string(cose) != string(k.COSE()) || a != fmt.Sprint(alg) || st != "probation" || at != x.clk.at() ||
			aaguid != "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" ||
			x.window(reg) != "finished" || len(x.records(1, "PASSKEY", `"event":"probation"`, reg, `"aaguid":"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"`)) != 1 {
			t.Fatalf("alg %d: %x %x %s %s %d %s", alg, credID, cose, a, st, at, x.window(reg))
		}
		// a later finish: contested, once alerted
		n := x.alertCount()
		var ch []byte
		x.s.db.QueryRow(`SELECT challenge FROM reg_windows WHERE id=?`, reg).Scan(&ch)
		other := webauthntest.NewKey(alg)
		for i := 0; i < 2; i++ {
			if rep := x.finish(reg, other.Register(tsBox, ch)); rep != `{"ok":false,"reason":"contested"}` {
				t.Errorf("alg %d, a later finish: %s", alg, rep)
			}
		}
		if x.window(reg) != "contested" || x.passkey(reg) != "contested" || x.alertCount() != n+1 ||
			len(x.records(1, "ALERT", `"reason":"passkey_contested"`, reg)) != 1 {
			t.Errorf("alg %d, contested: %s %s, %d alerts", alg, x.window(reg), x.passkey(reg), x.alertCount()-n)
		}
		// a finish that fails a check closes its window
		reg2, ch2 := x.register(t, "boxadmin")
		bad := webauthntest.NewKey(alg).Register(tsBox, ch2)
		bad.RPID = "tail1234.ts.net" // the tailnet's parent domain
		if rep := x.finish(reg2, bad); rep != `{"ok":false,"reason":"refused"}` || x.window(reg2) != "failed" ||
			len(x.records(1, "PASSKEY", `"event":"refused"`, reg2, `"check":"rp_id"`)) != 1 {
			t.Errorf("alg %d, a bad rpIdHash: %s, %s", alg, rep, x.window(reg2))
		}
		if rep := x.finish(reg2, webauthntest.NewKey(alg).Register(tsBox, ch2)); rep != `{"ok":false,"reason":"no_window"}` {
			t.Errorf("alg %d, after a failed finish: %s", alg, rep)
		}
		// a credential id a passkey has already
		reg3, ch3 := x.register(t, "boxadmin")
		if rep := x.finish(reg3, k.Register(tsBox, ch3)); rep != `{"ok":false,"reason":"refused"}` ||
			len(x.records(1, "PASSKEY", `"event":"refused"`, reg3, `"check":"credential"`)) != 1 {
			t.Errorf("alg %d, a credential id in use: %s", alg, rep)
		}
		// phone off: refused, and the window waits; past its 120 s: no_window
		reg4, ch4 := x.register(t, "boxadmin")
		x.serve(t, false)
		if rep := x.finish(reg4, webauthntest.NewKey(alg).Register(tsBox, ch4)); rep != `{"ok":false,"reason":"refused"}` || x.window(reg4) != "open" {
			t.Errorf("alg %d, phone off: %s %s", alg, rep, x.window(reg4))
		}
		x.serve(t, true)
		x.clk.add(120_000)
		if rep := x.finish(reg4, webauthntest.NewKey(alg).Register(tsBox, ch4)); rep != `{"ok":false,"reason":"no_window"}` {
			t.Errorf("alg %d, at 120 s: %s", alg, rep)
		}
		if rep := x.finish(ids.New(ids.Reg), webauthntest.NewKey(alg).Register(tsBox, ch4)); rep != `{"ok":false,"reason":"no_window"}` {
			t.Errorf("alg %d, an unknown window: %s", alg, rep)
		}
	}
}

// #353, PLAN-G13: the lookup returns the confirmed, unrevoked credentials of unrevoked approvers whose phone_allowed
// is 1, for the box's name: no credential in probation, contested, discarded or revoked, none of a removed approver
// or of one with phone_allowed 0, and none for another name.
func TestPasskeyLookup(t *testing.T) {
	x := newPKRig(t)
	for _, n := range []string{"removed", "nophone"} {
		x.approver(t, n)
	}
	add := func(name, state, rp string) string {
		reg := ids.New(ids.Reg)
		k := webauthntest.NewKey(webauthn.AlgES256)
		if _, err := x.s.db.Exec(`INSERT INTO passkeys(reg_id, approver, rp_id, cred_id, cred_id_hash, cose_key, cose_key_hash, alg, aaguid, attestation,
			sign_count, state, created_at) VALUES(?,?,?,?,?,?,?,-7,'a',x'00',0,?,?)`, reg, name, rp, k.CredID, sha(string(k.CredID)), k.COSE(),
			sha(string(k.COSE())), state, x.clk.at()); err != nil {
			t.Fatal(err)
		}
		return reg
	}
	good := add("boxadmin", "confirmed", tsBox)
	for _, s := range []string{"probation", "contested", "discarded"} {
		add("boxadmin", s, tsBox)
	}
	revoked := add("boxadmin", "confirmed", tsBox)
	x.s.db.Exec(`UPDATE passkeys SET revoked_at=1 WHERE reg_id=?`, revoked)
	add("removed", "confirmed", tsBox)
	x.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='removed'`)
	add("nophone", "confirmed", tsBox)
	x.s.db.Exec(`UPDATE approvers SET phone_allowed=0 WHERE name='nophone'`)
	add("boxadmin", "confirmed", "other.tail1234.ts.net")
	cs, err := credentials(x.s.db, tsBox)
	if err != nil || len(cs) != 1 || cs[0].regID != good || cs[0].approver != "boxadmin" || cs[0].alg != -7 {
		t.Fatalf("the lookup: %+v, %v", cs, err)
	}
	if cs, err := credentials(x.s.db, "nobox.tail1234.ts.net"); err != nil || len(cs) != 0 {
		t.Errorf("another name: %+v %v", cs, err)
	}
	// a credential the table moved past probation stays out of it, and keeps its key
	if _, err := x.s.db.Exec(`UPDATE passkeys SET state='probation' WHERE reg_id=?`, good); err == nil {
		t.Error("a confirmed passkey went back to probation")
	}
	if _, err := x.s.db.Exec(`UPDATE passkeys SET cose_key=x'01' WHERE reg_id=?`, good); err == nil {
		t.Error("a passkey's key changed")
	}
	if _, err := x.s.db.Exec(`UPDATE passkeys SET revoked_at=NULL WHERE reg_id=?`, revoked); err == nil {
		t.Error("a revoked passkey came back")
	}
	if _, err := x.s.db.Exec(`DELETE FROM passkeys WHERE reg_id=?`, revoked); err == nil {
		t.Error("a passkey row was deleted")
	}
}

// confirmP is passkey.confirm for reg, through the admin's CLI call: humanP's {ok, pending, h}, and P.
func (x *pkRig) confirmP(t *testing.T, reg string) (string, *approval.P) {
	t.Helper()
	rep := x.admin("passkey.confirm", map[string]any{"regId": reg})
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 3 {
		t.Fatalf("passkey.confirm %s: %v", reg, rep)
	}
	return id, x.pOf(t, id)
}

// #353: passkey.confirm is a human-started P bound to the credential: regId, the SHA-256 of its id and of its COSE key,
// its time and its AAGUID, expiring at the earlier of 15 min and the credential's discard. Signed by the credential's
// own approver, it runs and confirms the credential, in one guarded UPDATE; by another approver it is refused at the
// claim's re-check with NOT_FOUND_OR_NOT_OWNED, and the credential stays in probation. A contest between Recheck and
// the effect refuses the confirm. A contested window is contested; anything else but a credential in probation is
// no_window.
func TestPasskeyConfirm(t *testing.T) {
	x := newPKRig(t)
	other := x.approver(t, "gate2")
	reg, k := x.probation(t, "boxadmin", webauthn.AlgEdDSA)
	x.clk.add(60_000) // the P expires at the discard, 14 min from now
	id, p := x.confirmP(t, reg)
	var at int64
	x.s.db.QueryRow(`SELECT created_at FROM passkeys WHERE reg_id=?`, reg).Scan(&at)
	want := map[string]any{"regId": reg, "credIdHash": sha(string(k.CredID)), "coseKeyHash": sha(string(k.COSE())), "createdAt": json.Number(fmt.Sprint(at)),
		"aaguid": "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"}
	if p.Name != "passkey.confirm" || fmt.Sprint(p.Args) != "map[regId:"+reg+"]" || fmt.Sprint(p.Bound) != fmt.Sprint(want) || p.Task != "" ||
		fmt.Sprint(p.Chain) != "[human:"+userName(t)+"]" || p.ExpiresAt != at+900_000 {
		t.Fatalf("P: %+v; want bound %v and expiresAt %d", p, want, at+900_000)
	}
	// another approver's signature is refused at the claim's re-check
	if rep := x.approveWith(t, other, id); rep["state"] != "refused" || rep["reason"] != "NOT_FOUND_OR_NOT_OWNED" || x.passkey(reg) != "probation" {
		t.Errorf("signed by gate2: %v, the passkey %s", rep, x.passkey(reg))
	}
	// its own approver's runs
	id2, _ := x.confirmP(t, reg)
	if rep := x.approve(t, id2); rep["state"] != "executed" || fmt.Sprint(rep["result"]) != "map[credIdHash:"+sha(string(k.CredID))+"]" ||
		x.passkey(reg) != "confirmed" {
		t.Fatalf("signed by boxadmin: %v, the passkey %s", rep, x.passkey(reg))
	}
	var by string
	x.s.db.QueryRow(`SELECT confirmed_by FROM passkeys WHERE reg_id=?`, reg).Scan(&by)
	if cs, _ := credentials(x.s.db, tsBox); by != id2 || len(cs) != 1 || cs[0].regID != reg {
		t.Errorf("confirmed_by %s, the lookup %+v", by, cs)
	}
	if rep := x.admin("passkey.confirm", map[string]any{"regId": reg}); fmt.Sprint(rep) != "map[ok:false reason:no_window]" {
		t.Errorf("confirming a confirmed passkey: %v", rep)
	}
	// a contest between Recheck and the effect: the guarded UPDATE moves no row
	reg2, _ := x.probation(t, "boxadmin", webauthn.AlgES256)
	id3, p3 := x.confirmP(t, reg2)
	x.s.db.Exec(`UPDATE pending SET signer='boxadmin:ssh' WHERE id=?`, id3)
	row, lp, err := x.s.loadRow(id3)
	if err != nil || p3.Name != lp.Name {
		t.Fatal(err)
	}
	ex := passkeyConfirmExec{}
	if rep := ex.Recheck(x.s, id3, lp, row.Bound); rep != nil {
		t.Fatalf("Recheck: %v", rep)
	}
	x.s.db.Exec(`UPDATE reg_windows SET state='contested' WHERE id=?`, reg2)
	if out := ex.Effect(x.s, id3, lp, row.Bound); out.d.Code != ops.NotFoundOrNotOwned.String() || x.passkey(reg2) != "probation" {
		t.Errorf("an effect after a contest: %+v, the passkey %s", out, x.passkey(reg2))
	}
	if rep := x.admin("passkey.confirm", map[string]any{"regId": reg2}); fmt.Sprint(rep) != "map[ok:false reason:contested]" {
		t.Errorf("confirming a contested window: %v", rep)
	}
	// recovery of that confirm, after its INTENT: the credential holds no confirmation of it, so it failed
	if err := x.s.audit(map[string]any{"type": "INTENT", "opId": id3, "name": "passkey.confirm", "origin": "admin", "signer": "boxadmin:ssh",
		"args": lp.P.Args, "h": row.H, "bound": row.Bound}); err != nil {
		t.Fatal(err)
	}
	if rep := ex.Reconcile(x.s, pendingRow{ID: id3, Bound: row.Bound}, lp); rep["state"] != "failed" {
		t.Errorf("Reconcile of a confirm that never ran: %v", rep)
	}
	for _, r := range []string{ids.New(ids.Reg), "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"} {
		if rep := x.admin("passkey.confirm", map[string]any{"regId": r}); rep["ok"] != false {
			t.Errorf("confirm %s: %v", r, rep)
		}
	}
}

// unixPair is a connected pair of Unix sockets, in a short dir under /tmp: sun_path has 104 bytes on macOS.
func unixPair(t *testing.T) (cli, srv *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a := &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"}
	ln, err := net.ListenUnix("unix", a)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if cli, err = net.DialUnix("unix", nil, a); err != nil {
		t.Fatal(err)
	}
	if srv, err = ln.AcceptUnix(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); srv.Close() })
	return cli, srv
}

// userName is the test's own user, whom a human-started P names.
func userName(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

// #353: on a fake clock, a window past its 120 s takes no finish and the timer writes it down expired; a credential in
// probation past 15 min reads discarded in passkey.list and passkey.confirm, and the timer discards it; rootd's start
// expires every open window, whatever its time. Each move has its PASSKEY record.
func TestPasskeyExpiry(t *testing.T) {
	x := newPKRig(t)
	reg, _ := x.probation(t, "boxadmin", webauthn.AlgES256)
	open, ch := x.register(t, "boxadmin")
	x.clk.add(119_999)
	x.s.expirePasskeys(false)
	if x.window(open) != "open" || x.passkey(reg) != "probation" {
		t.Fatalf("before 120 s: %s %s", x.window(open), x.passkey(reg))
	}
	x.clk.add(1)
	if rep := x.finish(open, webauthntest.NewKey(webauthn.AlgES256).Register(tsBox, ch)); rep != `{"ok":false,"reason":"no_window"}` {
		t.Errorf("at 120 s: %s", rep)
	}
	x.s.expirePasskeys(false)
	if x.window(open) != "expired" || len(x.records(1, "PASSKEY", `"event":"expired"`, open)) != 1 {
		t.Errorf("the timer at 120 s: %s", x.window(open))
	}
	x.clk.add(900_000 - 120_000)
	list := x.admin("passkey.list", nil)
	b, _ := json.Marshal(list)
	if !strings.Contains(string(b), `"id":"`+reg+`","approver":"boxadmin","state":"discarded"`) || x.passkey(reg) != "probation" {
		t.Errorf("list at 15 min: %s", b)
	}
	if rep := x.admin("passkey.confirm", map[string]any{"regId": reg}); rep["reason"] != "no_window" {
		t.Errorf("confirm at 15 min: %v", rep)
	}
	x.s.expirePasskeys(false)
	if x.passkey(reg) != "discarded" || len(x.records(1, "PASSKEY", `"event":"discarded"`, reg)) != 1 {
		t.Errorf("the timer at 15 min: %s", x.passkey(reg))
	}
	fresh, _ := x.register(t, "boxadmin")
	x.s.expirePasskeys(true)
	if x.window(fresh) != "expired" {
		t.Errorf("a start: %s", x.window(fresh))
	}
}

// #353: passkey.revoke takes the approver lock: INTENT, then one transaction that revokes the passkey and denies the
// approved rows it signed, STALE:signer_revoked, then RESULT with their count. An unknown, or revoked, id is not_found;
// with auditd refusing the INTENT nothing changes. approver.remove revokes the approver's passkeys and expires its open
// window. passkey.list shows each passkey with its fields.
func TestPasskeyRevoke(t *testing.T) {
	x := newPKRig(t)
	x.approver(t, "gate2")
	reg, k := x.probation(t, "boxadmin", webauthn.AlgES256)
	signer := "boxadmin:pk:" + sha(string(k.CredID))
	held, _ := x.addP(t, "p-held")
	x.s.db.Exec(`UPDATE pending SET state='approved', signer=?, approved_at=? WHERE id=?`, signer, x.clk.at(), held)
	audit := x.s.audit
	x.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			return errors.New("auditd down")
		}
		return audit(r)
	}
	if rep := x.admin("passkey.revoke", map[string]any{"id": reg}); rep["ok"] != false || x.passkey(reg) != "probation" {
		t.Errorf("no INTENT ACK: %v %s", rep, x.passkey(reg))
	}
	x.s.audit = audit
	rep := x.admin("passkey.revoke", map[string]any{"id": reg})
	if fmt.Sprint(rep) != "map[denied:1 id:"+reg+" ok:true]" || x.passkey(reg) != "probation revoked" {
		t.Fatalf("revoke: %v %s", rep, x.passkey(reg))
	}
	if st, why := x.state(held); st != "denied" || why != "STALE:signer_revoked" {
		t.Errorf("the row it approved: %s %s", st, why)
	}
	if len(x.records(1, "RESULT", `"denied":1`)) != 1 {
		t.Error("no RESULT with the count")
	}
	for _, id := range []string{reg, ids.New(ids.Reg)} {
		if rep := x.admin("passkey.revoke", map[string]any{"id": id}); fmt.Sprint(rep) != "map[ok:false reason:not_found]" {
			t.Errorf("revoke %s again: %v", id, rep)
		}
	}
	// approver.remove: its passkeys revoked, its open window expired
	x.clk.add(1) // passkey.list below is oldest first by the ms, and by the ids' random bits within one (#767)
	reg2, _ := x.probation(t, "gate2", webauthn.AlgEdDSA)
	open, _ := x.register(t, "gate2")
	if rep := x.remove("gate2"); rep["ok"] != true || x.passkey(reg2) != "probation revoked" || x.window(open) != "expired" {
		t.Errorf("approver.remove: %v %s %s", rep, x.passkey(reg2), x.window(open))
	}
	list := x.admin("passkey.list", nil)
	b, _ := json.Marshal(list["passkeys"])
	var got []map[string]any
	json.Unmarshal(b, &got)
	if len(got) != 2 || got[0]["id"] != reg || got[0]["approver"] != "boxadmin" || got[0]["state"] != "probation" || got[0]["aaguid"] == "" ||
		got[0]["revoked_at"] == nil || got[0]["confirmed_at"] != nil || got[0]["last_used_at"] != nil || got[0]["created_at"] == nil || len(got[0]) != 8 {
		t.Errorf("passkey.list: %s", b)
	}
}
