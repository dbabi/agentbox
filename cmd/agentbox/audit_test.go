package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/audit"
	"agentbox/internal/rootd"
)

// segment returns recs as one segment's lines, each chained to the one before it (seq and prev) after prev and seq,
// and the last line's hash and seq. A close gets the body that names the record before it.
func segment(prev string, seq uint64, recs ...audit.Record) ([]byte, string, uint64) {
	var b []byte
	for _, r := range recs {
		seq++
		r.Seq, r.Prev = seq, prev
		if r.Type == audit.TypeClose {
			r.Body, _ = json.Marshal(map[string]any{"seq": seq - 1, "last_hash": prev})
		}
		line, _ := json.Marshal(r)
		h := sha256.Sum256(line)
		prev = hex.EncodeToString(h[:])
		b = append(append(b, line...), '\n')
	}
	return b, prev, seq
}

// #1048: `agentbox audit verify` names each INTENT that auditd wrote and never confirmed.
func TestAuditVerifyUnconfirmed(t *testing.T) {
	dir := t.TempDir()
	b, _, _ := segment(audit.ZeroHash, 0, audit.Record{Type: audit.TypeOpen}, audit.Record{Type: "INTENT"},
		audit.Record{Type: audit.TypeUnconfirmed, Body: json.RawMessage(`{"seq":2}`)})
	if err := os.WriteFile(filepath.Join(dir, audit.SegName(1)), b, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := stdout(t, func() error { return cmdAudit([]string{"verify", "--dir", dir}) })
	if first, _, _ := strings.Cut(string(out), "\n"); err != nil || first != "seg-000001.jsonl: 3 records, INTENT 2 never confirmed" {
		t.Errorf("%v: %s", err, out)
	}
}

// #117: audit verify also checks the logs that an import brought, each on a line of its own before the result. Without --dir they must be
// there; a copy may lack them, and its reader hears that.
func TestAuditVerifyPrior(t *testing.T) {
	older, h, n := segment(audit.ZeroHash, 0, audit.Record{TsWall: 1, BootID: "a", Type: audit.TypeOpen}, audit.Record{TsWall: 2, BootID: "a", Type: "TAINT"})
	im, _ := json.Marshal(audit.Import{Manifest: strings.Repeat("ab", 32), Release: "0.2.0", At: 1, Signer: "boxadmin:ssh", Agents: []string{"claude#1"},
		Chains: []audit.Chain{{Seq: n, Hash: h, Segments: 1}}})
	own, _, _ := segment(audit.ZeroHash, 0, audit.Record{TsWall: 3, BootID: "b", Type: audit.TypeOpen},
		audit.Record{TsWall: 4, BootID: "b", Type: audit.TypeImport, Producer: "rootd", Body: im})
	dir := t.TempDir()
	prior := audit.PriorDir(dir, 1)
	if err := errors.Join(os.MkdirAll(prior, 0o700), os.WriteFile(filepath.Join(prior, audit.SegName(1)), older, 0o600),
		os.WriteFile(filepath.Join(dir, audit.SegName(1)), own, 0o600)); err != nil {
		t.Fatal(err)
	}
	verify := func() (string, error) {
		out, err := stdout(t, func() error { return run([]string{"audit", "verify", "--dir", dir}) })
		return string(out), err
	}
	const seg, ok = "seg-000001.jsonl: 2 records\n", "audit verify: OK: 1 segments, 2 records\n"
	if out, err := verify(); err != nil || out != seg+"prior/1: 1 segments, 2 records: the log of an earlier box, as it was imported\n"+ok {
		t.Errorf("%v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(prior, audit.SegName(1)), older[:bytes.IndexByte(older, '\n')+1], 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := verify(); err == nil || !strings.HasPrefix(err.Error(), "audit verify: FAILED: prior/1: it ends with record 1,") || out != seg {
		t.Errorf("a log that lost its last record: %v\n%s", err, out)
	}
	if err := os.RemoveAll(filepath.Join(dir, "prior")); err != nil {
		t.Fatal(err)
	}
	if out, err := verify(); err != nil || out != seg+"prior/1: not checked: this copy lacks the log of an earlier box, which has 1 segments and ends with record 2\n"+ok {
		t.Errorf("a copy without that log: %v\n%s", err, out)
	}
	own1, prior1, err := audit.VerifyBox(dir, false)
	if err := verifyReport(own1, err, prior1...); err == nil || !strings.HasPrefix(err.Error(), "audit verify: FAILED: prior/1: ") {
		t.Errorf("a box without that log: %v", err)
	}
}

// §9 Access: `agentbox audit denial <id>` prints each DENY record with that id, and the DENY_FLOOD of their task or app
// (#750) and enforcer, from the chain as audit verify reads it: a line that doesn't chain is no record, and a hostile
// detail can't drive the terminal or forge a line.
func TestAuditDenial(t *testing.T) {
	const (
		hit    = "dn_01JF0000000000000000000001" // a proxy refusal: its first record, then its window's count
		other  = "dn_01JF0000000000000000000002" // rootd's record of a refused name
		evil   = "dn_01JF0000000000000000000003" // a detail with escapes, a newline, a bidi override and C1
		absent = "dn_01JF0000000000000000000004"
		app    = "dn_01JF0000000000000000000008" // app 12's own refusal
		task   = "task_01JF0000000000000000000005"
		task2  = "task_01JF0000000000000000000006"
		t0     = int64(1796119200000) // 2026-12-01T10:00:00Z
	)
	hostile := "a\x1b[2J\x1b]52;c;ZXZpbA==\x07 b\u202ec\u009b[31m\nDENY id=" + hit + " code=BUSY \"q\" \\ \u00e9"
	rec := func(typ, producer string, at int64, body map[string]any) audit.Record {
		b, _ := json.Marshal(body)
		return audit.Record{TsWall: at, TsBoot: at - t0, BootID: "b", Type: typ, Producer: producer, Body: b}
	}
	open := audit.Record{TsWall: t0, BootID: "b", Type: audit.TypeOpen}
	first := rec("DENY", "proxy", t0+10, map[string]any{"id": hit, "code": "EGRESS_NOT_ALLOWLISTED", "by": "proxy", "task": task,
		"agent": "a1", "count": 1, "first": t0, "last": t0})
	seg1, h, seq := segment(audit.ZeroHash, 0, open, first,
		rec("DENY", "rootd", t0+20, map[string]any{"id": other, "code": "EGRESS_NAME_REJECTED", "what": "non_public", "by": "keys",
			"subject": map[string]any{"host": "own.gate.test", "port": 443}, "count": 1, "first": t0 + 20, "last": t0 + 20,
			"detail": "192.88.99.15: route_not_unicast"}),
		audit.Record{TsWall: t0 + 30, BootID: "b", Type: audit.TypeClose})
	seg2, _, _ := segment(h, seq, audit.Record{TsWall: t0 + 40, BootID: "b", Type: audit.TypeOpen},
		rec("DENY", "proxy", t0+5050, map[string]any{"id": hit, "code": "EGRESS_NOT_ALLOWLISTED", "by": "proxy", "task": task,
			"agent": "a1", "count": 8, "first": t0, "last": t0 + 5000}),
		rec("DENY_FLOOD", "proxy", t0+5060, map[string]any{"task": task, "by": "proxy", "count": 12}),
		rec("DENY_FLOOD", "proxy", t0+5070, map[string]any{"task": task2, "by": "proxy", "count": 3}), // another task's
		rec("DENY_FLOOD", "git", t0+5080, map[string]any{"task": task, "by": "git", "count": 2}),      // another enforcer's
		rec("DENY", "proxy", t0+6000, map[string]any{"id": evil, "code": "EGRESS_DIAL_FAILED", "by": "proxy", "agent": "a2",
			"subject": map[string]any{"host": "x.example", "port": 443}, "count": 1, "first": t0 + 6000, "last": t0 + 6000,
			"detail": hostile}),
		rec("DENY", "proxy", t0+7000, map[string]any{"id": app, "code": "EGRESS_NOT_ALLOWLISTED", "what": "app", "by": "proxy", "app": 12,
			"subject": map[string]any{"host": "x.example", "port": 443}, "count": 1, "first": t0 + 7000, "last": t0 + 7000}),
		rec("DENY_FLOOD", "proxy", t0+7010, map[string]any{"app": 12, "by": "proxy", "count": 4}),
		rec("DENY_FLOOD", "proxy", t0+7020, map[string]any{"app": 13, "by": "proxy", "count": 5})) // another app's
	// bytes after the last record that don't chain, as a crash mid-append leaves them: never a record
	seg2 = append(seg2, `{"seq":99,"prev":"00","type":"DENY","producer":"proxy","body":{"id":"`+hit+`","code":"BUSY","by":"floor","count":99,"first":1,"last":1}}`+"\n"...)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, audit.SegName(1)), seg1, 0o640)
	os.WriteFile(filepath.Join(dir, audit.SegName(2)), seg2, 0o640)
	if _, err := audit.VerifyDir(dir); err != nil {
		t.Fatalf("the fixture chain does not verify: %v", err)
	}
	denial := func(dir, id string) (string, error) {
		out, err := stdout(t, func() error { return run([]string{"audit", "denial", "--dir", dir, id}) })
		return string(out), err
	}

	out, err := denial(dir, hit)
	want := "DENY id=" + hit + " code=EGRESS_NOT_ALLOWLISTED what=- by=proxy task=" + task + " agent=a1 op=- count=1" +
		" first=2026-12-01T10:00:00.000Z last=2026-12-01T10:00:00.000Z producer=proxy seq=2 at=2026-12-01T10:00:00.010Z detail=-\n" +
		"DENY id=" + hit + " code=EGRESS_NOT_ALLOWLISTED what=- by=proxy task=" + task + " agent=a1 op=- count=8" +
		" first=2026-12-01T10:00:00.000Z last=2026-12-01T10:00:05.000Z producer=proxy seq=6 at=2026-12-01T10:00:05.050Z detail=-\n" +
		"DENY_FLOOD task=" + task + " by=proxy count=12 producer=proxy seq=7 at=2026-12-01T10:00:05.060Z\n"
	if err != nil || out != want {
		t.Errorf("audit denial %s: %v\n%s\nwant\n%s", hit, err, out, want)
	}

	out, err = denial(dir, other)
	want = "DENY id=" + other + " code=EGRESS_NAME_REJECTED what=non_public by=keys task=- agent=- op=- host=own.gate.test port=443" +
		" count=1 first=2026-12-01T10:00:00.020Z last=2026-12-01T10:00:00.020Z producer=rootd seq=3 at=2026-12-01T10:00:00.020Z" +
		` detail="192.88.99.15: route_not_unicast"` + "\n"
	if err != nil || out != want {
		t.Errorf("audit denial %s: %v\n%s\nwant\n%s", other, err, out, want)
	}

	out, err = denial(dir, app)
	want = "DENY id=" + app + " code=EGRESS_NOT_ALLOWLISTED what=app by=proxy task=- agent=- op=- app=12 host=x.example port=443" +
		" count=1 first=2026-12-01T10:00:07.000Z last=2026-12-01T10:00:07.000Z producer=proxy seq=11 at=2026-12-01T10:00:07.000Z detail=-\n" +
		"DENY_FLOOD task=- by=proxy app=12 count=4 producer=proxy seq=12 at=2026-12-01T10:00:07.010Z\n"
	if err != nil || out != want {
		t.Errorf("audit denial %s: %v\n%s\nwant\n%s", app, err, out, want)
	}

	out, err = denial(dir, evil)
	if err != nil || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, " detail="+strconv.QuoteToASCII(hostile)+"\n") ||
		strings.ContainsFunc(strings.TrimSuffix(out, "\n"), func(r rune) bool { return r < ' ' || r > '~' }) {
		t.Errorf("audit denial %s: %v: a hostile detail must stay on its line, quoted, in printable ASCII:\n%q", evil, err, out)
	}

	for _, id := range []string{absent, "pnd_01JF0000000000000000000007"} { // an ask's DENY carries its pending id
		if out, err = denial(dir, id); err == nil || err.Error() != "no DENY record "+id || exitStatus(err) != 1 || out != "" {
			t.Errorf("audit denial %s: %v (exit %d), output %q; want no DENY record and exit 1", id, err, exitStatus(err), out)
		}
	}
	for _, bad := range []string{"dn_bad", "task_01JF0000000000000000000005", strings.ToLower(hit), hit + " "} {
		if out, err = denial(dir, bad); !errors.Is(err, errUsage) || out != "" {
			t.Errorf("audit denial %q: %v, output %q; want the usage error, which exits 2", bad, err, out)
		}
	}

	// a chain that breaks: the records before the break, then the failure
	broken := t.TempDir()
	cut, _, _ := segment(audit.ZeroHash, 0, open, first)
	os.WriteFile(filepath.Join(broken, audit.SegName(1)), cut, 0o640)
	os.WriteFile(filepath.Join(broken, audit.SegName(2)), seg2, 0o640)
	out, err = denial(broken, hit)
	if err == nil || !strings.Contains(err.Error(), "must end in close") || !strings.HasPrefix(out, "DENY id="+hit+" ") || strings.Count(out, "\n") != 1 {
		t.Errorf("audit denial on a broken chain: %v, output %q; want the first record, then the failure", err, out)
	}
}

// #143: `agentbox audit who` takes one pending id or one full commit id, and anything else is the usage error, which
// exits 2, with nothing sent; rootd gets audit.who with id or with oid.
func TestAuditWhoArgs(t *testing.T) {
	const pnd, oid = "pnd_01JF0000000000000000000001", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	got := fakeAdmin(t, `{"ok":true,"ops":[],"more":false,"mismatches":[],"auditUnavailable":false}`)
	for _, bad := range [][]string{{}, {pnd, oid}, {"pnd_bad"}, {strings.ToLower(pnd)}, {"dn_01JF0000000000000000000001"}, {oid[:7]},
		{strings.ToUpper(oid)}, {oid + "a"}, {"-x", pnd}, {pnd + " "}} {
		if out, err := stdout(t, func() error { return run(append([]string{"audit", "who"}, bad...)) }); !errors.Is(err, errUsage) || len(out) != 0 {
			t.Errorf("audit who %q: %v, output %q; want the usage error", bad, err, out)
		}
	}
	if len(got()) != 0 {
		t.Fatalf("a usage error reached rootd: %q", got())
	}
	for _, arg := range []string{pnd, oid, strings.Repeat("b", 64)} {
		if _, err := stdout(t, func() error { return run([]string{"audit", "who", arg}) }); err == nil || exitStatus(err) != 1 {
			t.Errorf("audit who %s with no rows: %v, want exit 1", arg, err)
		}
	}
	want := []string{`{"id":"` + pnd + `","op":"audit.who"}`, `{"oid":"` + oid + `","op":"audit.who"}`, `{"oid":"` + strings.Repeat("b", 64) + `","op":"audit.who"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
}

// #143: audit who prints each row on one line, then each mismatch, and exits 0 only on a clean match: rows, none in
// disagreement with the audit log, and auditd up. Each value goes through internal/escape, quoted when it holds a
// space, a quote, a backslash or anything but printable ASCII, so a hostile URL can't drive the terminal, end its line
// or forge a field.
func TestAuditWhoOutput(t *testing.T) {
	const (
		id, re, pol = "pnd_01JF0000000000000000000001", "pnd_01JF0000000000000000000002", "pnd_01JF0000000000000000000003"
		t0          = int64(1796119200000) // 2026-12-01T10:00:00Z
	)
	oid := strings.Repeat("a", 40)
	hostile := "https://github.com/acme/app/pull/1\x1b[2J\n" + re + ` agent=root "q" \ ` + "\u202e\u0336"
	idx := int64(1)
	rows := []rootd.WhoRow{
		{ID: id, Op: "gh.pr.create", Kind: "ask", State: "executed", CreatedAt: t0, ApprovedAt: t0 + 60_000, ExpiresAt: t0 + 900_000, Agent: "gg",
			Task: "task_01JF0000000000000000000005", Chain: []string{"human:root", "agent:gg"}, Origin: "admin:req_01JF0000000000000000000006",
			Trace: "trace_01JF0000000000000000000007", Remote: "gg-origin", RemoteURL: "https://github.com/acme/app", Project: "app",
			Ref: "refs/heads/agent/gg/x", OID: oid, Result: &rootd.WhoResult{HeadOID: oid, Number: 1, URL: hostile}, Signer: "boxadmin:ssh",
			Fingerprint: "SHA256:Zm9v+/x", Audit: "executed"},
		{ID: re, Op: "repo.push", Kind: "run", State: "executed", CreatedAt: t0 + 1, ExpiresAt: t0 + 900_001, Agent: "gg", Signer: "boxadmin:ssh",
			Policy: &rootd.WhoPolicy{ID: pol, InForce: true, SetAt: t0 - 1000}, Batch: id, BatchIdx: &idx, Audit: "executed"},
		{ID: pol, Op: "push.policy.set", Kind: "ask", State: "refused", Reason: "STALE:remote_changed", CreatedAt: t0 + 2, ExpiresAt: t0 + 900_002,
			Agent: "gg", Human: "root", Signer: "root:admin", NoSignature: true, Policy: &rootd.WhoPolicy{ID: re}},
		{ID: "pnd_01JF0000000000000000000004", Op: "repo.push", Kind: "ask", State: "pending", CreatedAt: t0 + 3, ExpiresAt: t0 + 900_003, Agent: "gg",
			Signer: "boxadmin:pk:" + strings.Repeat("e", 8), CredIDHash: strings.Repeat("e", 8), Next: re},
	}
	lines := []string{
		id + " op=gh.pr.create kind=ask state=executed created=2026-12-01T10:00:00.000Z approved=2026-12-01T10:01:00.000Z expires=2026-12-01T10:15:00.000Z" +
			" agent=gg task=task_01JF0000000000000000000005 chain=human:root,agent:gg origin=admin:req_01JF0000000000000000000006" +
			" trace=trace_01JF0000000000000000000007 remote=gg-origin url=https://github.com/acme/app project=app ref=refs/heads/agent/gg/x oid=" + oid +
			" result.headOid=" + oid + " result.number=1" +
			` result.url="https://github.com/acme/app/pull/1\u{001B}[2J\u{000A}` + re + ` agent=root \"q\" \\ \u{202E}\u{0336}"` +
			" signer=boxadmin:ssh fingerprint=SHA256:Zm9v+/x audit=executed",
		re + " op=repo.push kind=run state=executed batch=" + id + " batchIdx=1 created=2026-12-01T10:00:00.001Z expires=2026-12-01T10:15:00.001Z agent=gg" +
			" signer=boxadmin:ssh policy=" + pol + " policy.inForce=yes policy.setAt=2026-12-01T09:59:59.000Z audit=executed",
		pol + " op=push.policy.set kind=ask state=refused reason=STALE:remote_changed created=2026-12-01T10:00:00.002Z expires=2026-12-01T10:15:00.002Z" +
			" agent=gg human=root signer=root:admin signature=none policy=" + re + " policy.inForce=no",
		"pnd_01JF0000000000000000000004 op=repo.push kind=ask state=pending next=" + re + " created=2026-12-01T10:00:00.003Z" +
			" expires=2026-12-01T10:15:00.003Z agent=gg signer=boxadmin:pk:eeeeeeee credIdHash=eeeeeeee",
	}
	who := func(r rootd.WhoReply) (string, error) {
		t.Helper()
		b, _ := json.Marshal(r)
		fakeAdmin(t, string(b))
		out, err := stdout(t, func() error { return run([]string{"audit", "who", oid}) })
		if strings.ContainsFunc(string(out), func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) {
			t.Errorf("not printable ASCII: %q", out)
		}
		return string(out), err
	}
	out, err := who(rootd.WhoReply{OK: true, Ops: rows, Mismatches: []rootd.WhoMismatch{}})
	if err != nil || out != strings.Join(lines, "\n")+"\n" {
		t.Errorf("a clean match: %v\n%s\nwant\n%s", err, out, strings.Join(lines, "\n")+"\n")
	}
	out, err = who(rootd.WhoReply{OK: true, Ops: rows[:1], More: true, Mismatches: []rootd.WhoMismatch{}})
	if err != nil || out != lines[0]+"\nmore: these are the oldest 1, and newer ones name it too\n" {
		t.Errorf("more: %v\n%s", err, out)
	}
	// each other answer exits 1
	for _, c := range []struct {
		name string
		rep  rootd.WhoReply
		tail string
		err  string
	}{
		{"no rows", rootd.WhoReply{OK: true, Ops: []rootd.WhoRow{}}, "", "audit who: no operation names " + oid},
		{"a mismatch", rootd.WhoReply{OK: true, Ops: rows[:1], Mismatches: []rootd.WhoMismatch{{ID: id, What: "status", Rootd: "executed", Audit: "failed"},
			{ID: id, What: "intent", Rootd: "executed"}}}, "mismatch id=" + id + " what=status rootd=executed audit=failed\nmismatch id=" + id +
			" what=intent rootd=executed audit=-\n", "audit who: 2 disagreements between rootd's rows and the audit log"},
		{"auditd down", rootd.WhoReply{OK: true, Ops: rows[:1], AuditUnavailable: true}, "",
			"audit who: auditd did not answer, so the operations that ran are not checked against the audit log"},
	} {
		out, err := who(c.rep)
		if err == nil || err.Error() != c.err || exitStatus(err) != 1 || len(c.rep.Ops) > 0 && out != lines[0]+"\n"+c.tail || len(c.rep.Ops) == 0 && out != "" {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
	}
	// a refusal: rootd's line, escaped, and exit 1
	fakeAdmin(t, `{"ok":false,"reason":"bad_request","error":"x`+"\u001b"+`[2J"}`)
	if out, err := stdout(t, func() error { return run([]string{"audit", "who", id}) }); err == nil || exitStatus(err) != 1 ||
		string(out) != `{"ok":false,"reason":"bad_request","error":"x\u001b[2J"}`+"\n" {
		t.Errorf("a refusal: %v, %q", err, out)
	}
}
