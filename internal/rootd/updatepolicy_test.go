package rootd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
)

// updates is update.policy.set policy from peer p on rootd-admin.sock.
func (g *gitRig) updates(p peer, policy string) reply {
	return g.s.admin(request{Op: "update.policy.set", Args: json.RawMessage(`{"policy":` + strconv.Quote(policy) + `}`)}, p)
}

// signDelta sets the update policy the way a human does: delta from the admin, approved by approver #1. It returns the
// policy's id, the P's.
func (g *gitRig) signDelta(t *testing.T) string {
	t.Helper()
	id := str(g.updates(peer{uid: uint32(os.Getuid())}, "delta"), "pending")
	if ap := g.approve(t, id); ap["state"] != "executed" {
		t.Fatalf("update.policy.set delta %q, approved: %v", id, ap)
	}
	return id
}

// policyNow is the update policy in force: its P, or why it reads off.
func (g *gitRig) policyNow() string {
	u, err := g.s.updatePolicy()
	if err != nil {
		return "off: " + err.Error()
	}
	return u.Pending
}

func (g *gitRig) policyFile() string { b, _ := os.ReadFile(g.s.cfg.UpdatePolicy); return string(b) }

// TestUpdatePolicySet: delta makes a human-started P from root and from the admin, bound to the reboot time and this
// release's rules (#744). A P alone sets nothing, and once it is signed the executor writes the file in JCS, with the
// signer and the P it comes from. Anything but delta and off is refused.
func TestUpdatePolicySet(t *testing.T) {
	g := newGitRig(t)
	c := g.clocked()
	admin := peer{uid: uint32(os.Getuid())}
	for _, args := range []string{`{"policy":"on"}`, `{"policy":""}`, `{}`, `{"policy":"delta","reboot":"05:00"}`, `{"policy":1}`, `null`} {
		if rep := g.s.admin(request{Op: "update.policy.set", Args: json.RawMessage(args)}, admin); rep["reason"] != "bad_request" {
			t.Errorf("%s: %v", args, rep)
		}
	}
	if n := g.asks(); n != 0 || g.policyNow() != "off: "+errNoUpdatePolicy.Error() {
		t.Fatalf("the refusals made %d rows, the policy is %s", n, g.policyNow())
	}
	var last string
	for _, p := range []peer{{uid: 0}, admin} {
		rep := g.updates(p, "delta")
		id := str(rep, "pending")
		if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 3 || rep["h"] == "" {
			t.Fatalf("uid %d: %v", p.uid, rep)
		}
		u, _ := user.LookupId(strconv.Itoa(int(p.uid)))
		var task, agent, kind, bound string
		g.s.db.QueryRow(`SELECT task, agent, kind, bound FROM pending WHERE id=?`, id).Scan(&task, &agent, &kind, &bound)
		if P := g.pOf(t, id); task != "" || agent != "" || kind != "ask" || bound != `{"policy":"delta","reboot":"04:00","rules":"0.6.0"}` ||
			fmt.Sprint(P.Chain) != "[human:"+u.Username+"]" || jsonOf(P.Args) != `{"policy":"delta"}` {
			t.Errorf("uid %d: row %q %q %q %s, P chain %v args %s", p.uid, task, agent, kind, bound, P.Chain, jsonOf(P.Args))
		}
		last = id
	}
	if g.policyFile() != "" {
		t.Fatal("a P alone set the policy")
	}
	c.add(60_000)
	if ap := g.approve(t, last); ap["state"] != "executed" {
		t.Fatalf("approved: %v", ap)
	}
	want := fmt.Sprintf(`{"pending":%q,"policy":"delta","reboot":"04:00","rules":"0.6.0","setAt":%d,"signer":"boxadmin:ssh","v":1}`, last, c.at())
	if g.policyFile() != want || g.policyNow() != last {
		t.Errorf("the file %s, want %s; the policy is %s", g.policyFile(), want, g.policyNow())
	}
	if fi, err := os.Stat(g.s.cfg.UpdatePolicy); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", fi.Mode(), err)
	}
	if in := g.record("INTENT", last); !strings.Contains(in, `"origin":"admin"`) || !strings.Contains(in, `"signer":"boxadmin:ssh"`) || !strings.Contains(in, `"sig":{`) {
		t.Errorf("its INTENT: %s", in)
	}
}

// TestUpdatePolicyOff: off is unsigned and audited, and deletes the file at once (#744). With no ACK nothing changes, a
// delete that fails says so, and off with no policy stays off.
func TestUpdatePolicyOff(t *testing.T) {
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	id := g.signDelta(t)
	audit := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			return &auditNACK{code: "AUDIT_UNAVAILABLE"}
		}
		return audit(r)
	}
	if rep := g.updates(admin, "off"); rep["ok"] != false || g.policyNow() != id {
		t.Fatalf("off with no ACK: %v, the policy is %s", rep, g.policyNow())
	}
	g.s.audit = audit
	for i, want := range []bool{true, false} {
		rep := g.updates(admin, "off")
		if rep["ok"] != true || rep["changed"] != want || g.policyNow() != "off: "+errNoUpdatePolicy.Error() {
			t.Errorf("off #%d: %v, the policy is %s", i+1, rep, g.policyNow())
		}
	}
	if chain := g.chain(); strings.Count(chain, `"args":{"policy":"off"},`) != 2 || strings.Count(chain, `"changed":true`) != 1 || strings.Count(chain, `"changed":false`) != 1 {
		t.Errorf("off's records: %s", chain)
	}
	os.MkdirAll(filepath.Join(g.s.cfg.UpdatePolicy, "x"), 0o700) // what no delete of a file takes away
	if rep := g.updates(admin, "off"); rep["ok"] != false || !strings.Contains(g.chain(), `"status":"failed"`) {
		t.Errorf("off that can't delete the file: %v", rep)
	}
}

// TestUpdatePolicyReads: the policy reads off, and says why, for any bytes but the file its executor writes, for another
// release's rules and for a signer that is no approver any more (#744).
func TestUpdatePolicyReads(t *testing.T) {
	g := newGitRig(t)
	g.approver(t, "second") // or the last approver can't go
	id := g.signDelta(t)
	good := g.policyFile()
	for _, c := range []struct{ name, file, want string }{
		{"as written", good, id},
		{"empty", "", "off: the file is not an update policy"},
		{"a newline at its end", good + "\n", "off: the file is not a canonical update policy"},
		{"a key it doesn't know", strings.Replace(good, `"v":1`, `"v":1,"w":2`, 1), "off: the file is not a canonical update policy"},
		{"a key twice", strings.Replace(good, `"v":1`, `"v":1,"v":1`, 1), "off: the file is not a canonical update policy"},
		{"another key order", strings.Replace(`{"v":1,`+good[1:], `,"v":1}`, `}`, 1), "off: the file is not a canonical update policy"},
		{"another version", strings.Replace(good, `"v":1`, `"v":2`, 1), "off: the file is not an update policy of this release"},
		{"another policy", strings.Replace(good, `"delta"`, `"all"`, 1), "off: the file is not an update policy of this release"},
		{"another reboot time", strings.Replace(good, "04:00", "12:00", 1), "off: the file is not an update policy of this release"},
		{"a passkey's", strings.Replace(good, "boxadmin:ssh", "boxadmin:pk:ab", 1), "off: the file is not an update policy of this release"},
		{"no P", strings.Replace(good, id, "op_1", 1), "off: the file is not an update policy of this release"},
		{"other rules", strings.Replace(good, `"0.6.0"`, `"0.5.0"`, 1), "off: an approver signed the rules of release 0.5.0, and this is 0.6.0"},
		{"no approver's", strings.Replace(good, "boxadmin:ssh", "mallory:ssh", 1), "off: mallory:ssh, which signed it, is no longer an approver"},
	} {
		if err := os.WriteFile(g.s.cfg.UpdatePolicy, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := g.policyNow(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	os.WriteFile(g.s.cfg.UpdatePolicy, []byte(good), 0o600)
	if rep := g.remove("boxadmin"); rep["ok"] != true {
		t.Fatal(rep)
	}
	if got := g.policyNow(); got != "off: boxadmin:ssh, which signed it, is no longer an approver" {
		t.Errorf("its signer was removed: %s", got)
	}
}

// TestUpdatePolicyStale: execute compares P's updatePolicyDigest with the file's (#744): a P bound before the policy was
// set, changed or turned off is refused STALE{policy_changed}, and one bound since runs. A file that can't be read
// refuses too.
func TestUpdatePolicyStale(t *testing.T) {
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	n := 0
	ask := func() string {
		n++
		return g.comment(t, g.startTaskID(t), n).ID
	}
	ends := func(name, id, want string) {
		t.Helper()
		g.approve(t, id)
		if got := g.rowStates(id); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	before := ask()
	other := str(g.updates(admin, "delta"), "pending")
	g.signDelta(t)
	ends("bound before delta", before, "refused STALE:policy_changed")
	ends("a second delta, bound before the first", other, "refused STALE:policy_changed")
	ends("bound under delta", ask(), "executed")
	before = ask()
	g.updates(admin, "off")
	ends("bound before off", before, "refused STALE:policy_changed")
	before = ask()
	os.Mkdir(g.s.cfg.UpdatePolicy, 0o700)
	ends("the file can't be read", before, "refused EFFECT_FAILED")
}

// TestUpdatePolicyCrash: rootd dies between the write and its RESULT, or before the write: the next start reads the file,
// and the row ends as what it finds (#744).
func TestUpdatePolicyCrash(t *testing.T) {
	g := newGitRig(t)
	for point, want := range map[string]string{"pending.effect": "executed", "pending.intent": "failed EFFECT_FAILED"} {
		os.Remove(g.s.cfg.UpdatePolicy)
		id := str(g.updates(peer{uid: uint32(os.Getuid())}, "delta"), "pending")
		fired := g.crashAt(point)
		g.approveOnly(t, g.key, id)
		g.wait()
		if !fired() || g.rowStates(id) != "executing" {
			t.Fatalf("%s: fired %v, %s", point, fired(), g.rowStates(id))
		}
		g.restart()
		if got := g.rowStates(id); got != want || (g.policyNow() == id) != (want == "executed") {
			t.Errorf("%s, restarted: %s, the policy is %s", point, got, g.policyNow())
		}
	}
}

// TestUpdatePolicyRollback: an os.rollback that commits ends the policy in force, whatever the clock says, and one that
// falls back doesn't (#744). An approver who signs delta again starts a new one.
func TestUpdatePolicyRollback(t *testing.T) {
	m := newOSSim(t)
	c := m.clocked()
	boot := 1
	rollback := func(commits bool) {
		t.Helper()
		id := m.asked(t, "os.rollback", `{"gen":1}`)
		m.during = func(step string) { m.s.stopping.Store(step == "reboot") }
		m.approve(t, id)
		m.during = nil
		boot++
		to := map[bool]string{true: "gen-1", false: "gen-3"}[commits]
		m.reboot(to, fmt.Sprint("boot-", boot))
		m.s.reconcileStart()
		m.s.settleOS()
		want := "failed EFFECT_FAILED"
		if commits {
			want = "executed"
			if rep := m.s.admin(request{Op: "os.healthy", Gen: to}, peer{uid: 0}); rep["ok"] != true {
				t.Fatalf("os.healthy: %v", rep)
			}
		}
		if got := m.row(id); got != want {
			t.Fatalf("the rollback: %s, want %s", got, want)
		}
	}
	id := m.signDelta(t)
	rollback(false)
	if got := m.policyNow(); got != id {
		t.Fatalf("a rollback that fell back: the policy is %s", got)
	}
	c.add(-3_600_000) // the clock is set back an hour: the commit reads older than setAt
	file := m.policyFile()
	rollback(true)
	if got := m.policyNow(); got != "off: "+errRolledBack.Error() || m.policyFile() != file {
		t.Errorf("a committed rollback: the policy is %s", got)
	}
	again := m.signDelta(t)
	if got := m.policyNow(); got != again || again == id {
		t.Errorf("delta signed again: %s, want %s", got, again)
	}
}

// FuzzUpdatePolicy: control/update-policy's bytes are read only as the executor writes them, so one policy has one file and
// one digest (#744).
func FuzzUpdatePolicy(f *testing.F) {
	const id = "pnd_01JF0000000000000000000001"
	good := `{"pending":"` + id + `","policy":"delta","reboot":"04:00","rules":"0.7.0","setAt":1798000000000,"signer":"boxadmin:ssh","v":1}`
	for _, b := range []string{good, good + " ", strings.Replace(good, `"v":1`, `"V":1`, 1), strings.Replace(good, "1798000000000", "1798000000000.0", 1),
		strings.Replace(good, "1798000000000", "9007199254740993", 1), strings.Replace(good, "0.7.0", "<\\u2028>", 1), `{}`, `null`, `[]`, ``} {
		f.Add([]byte(b))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := parseUpdatePolicy(b)
		if err != nil {
			if u != (updatePolicy{}) {
				t.Fatalf("refused, with %+v", u)
			}
			return
		}
		if c, err := u.canonical(); err != nil || !bytes.Equal(b, c) || approval.HashHex(b) != approval.HashHex(c) {
			t.Fatalf("%q reads as %+v, whose file is %q (%v)", b, u, c, err)
		}
		if u.V != 1 || u.Policy != "delta" || u.Reboot != updateReboot || !strings.HasSuffix(u.Signer, ":ssh") || !ids.Is(ids.Pending, u.Pending) || u.SetAt < 1 {
			t.Fatalf("%q reads as %+v", b, u)
		}
	})
}
