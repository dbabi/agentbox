package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ids"

	"golang.org/x/sys/unix"
)

type box struct {
	t      testing.TB
	dir    string
	s      *Server
	wall   int64
	boot   int64
	bootID string
	gap    int64 // time before each request: a minute, so none repeats another (#892), unless a test sets it
	avail  uint64
	crash  string              // point at which the next server panics, once
	sealer func(Sealer) Sealer // if set, wraps rootd's half for the next start
}

type crashed struct{ point string }

func newBox(t testing.TB) *box {
	b := &box{t: t, dir: tempDir(t), wall: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC).UnixMilli(), boot: 5000, bootID: "boot-1", gap: repeatMs, avail: 100 << 30}
	b.start()
	return b
}

func (b *box) hook(p string) {
	if p == b.crash {
		b.crash = ""
		panic(crashed{p})
	}
}

// start runs a fresh auditd process on the box's directory, as systemd would after a crash or reboot.
func (b *box) start() {
	b.t.Helper()
	b.up()
	b.settle()
}

// up is start until READY=1.
func (b *box) up() {
	b.t.Helper()
	if b.s != nil {
		b.s.Close()
	}
	b.s = b.server()
	if err := b.s.Start(); err != nil {
		b.t.Fatalf("Start: %v", err)
	}
}

// server is a new auditd process on the box's directory, not started yet.
func (b *box) server() *Server {
	var files Sealer = &Files{Dir: b.dir, UID: os.Getuid(), GID: os.Getgid(), Crash: b.hook}
	if b.sealer != nil {
		files = b.sealer(files)
	}
	return &Server{Dir: b.dir, Seal: files, SegmentBytes: 2048, ReserveBytes: 1 << 20, Crash: b.hook, BootID: b.bootID,
		Wall: func() int64 { b.wall += 10; return b.wall }, Boot: func() int64 { b.boot += 10; return b.boot },
		Avail: func() (uint64, error) { return b.avail, nil }, Logf: b.t.Logf}
}

// settle is the daemon's Settle after READY=1: an error only logs, as each record tries again.
func (b *box) settle() {
	b.t.Helper()
	err := b.s.Settle()
	if errors.Is(err, syscall.EPERM) && strings.Contains(err.Error(), "chattr") {
		// the unprivileged CI go test lands here; CI's sudo step reruns this package and fails on any skip
		b.t.Skipf("skipped: chattr needs CAP_LINUX_IMMUTABLE, as rootd has (§9); run as root to cover it: %v", err)
	}
	if err != nil {
		b.t.Logf("Settle: %v", err)
	}
}

// send handles one request; it reports a crash hook firing as a crashed reply instead of panicking the test.
func (b *box) send(p string, rec string) (rep Reply, crash string) {
	defer func() {
		if r := recover(); r != nil {
			c, ok := r.(crashed)
			if !ok {
				panic(r)
			}
			crash = c.point
		}
	}()
	uid := uint32(1000)
	if p == rootdProducer {
		uid = 0
	}
	b.wall, b.boot = b.wall+b.gap, b.boot+b.gap
	return b.s.Handle(p, uid, 42, []byte(rec)), ""
}

func (b *box) ok(p, rec string) Reply {
	b.t.Helper()
	r, c := b.send(p, rec)
	if c != "" || !r.OK {
		b.t.Fatalf("%s %s: want ACK, got %+v (crash %q)", p, rec, r, c)
	}
	return r
}

func (b *box) nack(p, rec, code string) Reply {
	b.t.Helper()
	r, _ := b.send(p, rec)
	if r.OK || r.Code != code {
		b.t.Fatalf("%s %s: want NACK %s, got %+v", p, rec, code, r)
	}
	return r
}

func (b *box) taint(subject string) taintRow {
	b.t.Helper()
	tx, err := b.s.db.Begin()
	if err != nil {
		b.t.Fatal(err)
	}
	defer tx.Rollback()
	row, err := get(tx, subject)
	if err != nil {
		b.t.Fatal(err)
	}
	return row
}

func (b *box) verify() []SegReport {
	b.t.Helper()
	rep, err := VerifyDir(b.dir)
	if err != nil {
		b.t.Fatalf("verify: %v (%+v)", err, rep)
	}
	return rep
}

func TestChainVerifyAndTamper(t *testing.T) {
	b := newBox(t)
	for i := 0; i < 40; i++ { // several rotations at 2 KiB
		b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"connect:example.com"}`)
	}
	b.start() // a restart in the same boot keeps the segment
	b.ok("agentboxd", `{"type":"DENY","id":"dn_01JF0000000000000000000000","code":"EGRESS_NOT_ALLOWLISTED","by":"proxy","subject":{"host":"x.example","port":443},"count":1,"first":1,"last":1}`)
	rep := b.verify()
	if len(rep) < 3 {
		t.Fatalf("want rotations at 2 KiB, got %d segments", len(rep))
	}
	for _, r := range rep[:len(rep)-1] {
		if !r.Closed {
			t.Fatalf("%s not closed", SegName(r.Seg))
		}
	}
	// a changed byte in a sealed segment breaks the chain
	p := filepath.Join(b.dir, SegName(1))
	data, _ := os.ReadFile(p)
	unlock(t, p) // as root the sealed segment is immutable; an attacker with CAP_LINUX_IMMUTABLE clears that first
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "connect:example.com", "connect:exbmple.com", 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDir(b.dir); err == nil {
		t.Fatal("verify passed a tampered segment")
	}
	if err := os.WriteFile(p, data, 0o640); err != nil {
		t.Fatal(err)
	}
	unlock(t, filepath.Join(b.dir, SegName(2)))
	if err := os.Remove(filepath.Join(b.dir, SegName(2))); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDir(b.dir); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("verify passed a missing segment: %v", err)
	}
}

func TestTornTail(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	ns, _ := Segments(b.dir)
	p := filepath.Join(b.dir, SegName(ns[len(ns)-1]))
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"seq":99,"prev":"ab`) // a crash mid-append
	f.Close()
	if _, err := VerifyDir(b.dir); err != nil {
		t.Fatalf("an undeclared tail in the newest segment is not an error: %v", err)
	}
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	// crash again: once right after auditd's "\n", once mid-way through the torn record itself
	b.s.Close()
	f, _ = os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString("garbage\n{\"seq\":")
	f.Close()
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`)
	torn := 0
	for _, r := range b.verify() {
		torn += len(r.Torn)
	}
	if torn != 2 {
		t.Fatalf("want 2 torn ranges, got %d", torn)
	}
}

func TestCrashMidSeal(t *testing.T) {
	for _, point := range []string{"close-written", "immutable-set", "next-created", "sealed"} {
		t.Run(point, func(t *testing.T) {
			b := newBox(t)
			b.crash = point
			for i := 0; ; i++ {
				_, c := b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
				if c != "" {
					break
				}
				if i > 100 {
					t.Fatal("no rotation")
				}
			}
			b.start()
			for i := 0; i < 30; i++ { // and through the next rotation
				b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
			}
			b.verify()
		})
	}
}

func TestClockStepBackAcrossMidnight(t *testing.T) {
	b := newBox(t)
	b.wall = time.Date(2026, 11, 21, 0, 0, 30, 0, time.UTC).UnixMilli()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`) // the step forward is logged too
	b.wall = time.Date(2026, 11, 20, 23, 59, 30, 0, time.UTC).UnixMilli()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	rep := b.verify()
	if len(rep) != 1 || rep[0].ClockSteps != 2 {
		t.Fatalf("want one segment with 2 clock_step records, got %+v", rep)
	}
}

// rootdDown is rootd's half while rootd is not up yet: every call fails, and counts.
type rootdDown struct {
	Sealer
	down  *bool
	calls *int
}

func (r rootdDown) Create(seg uint64) error {
	if *r.calls++; *r.down {
		return errors.New("rootd is not up")
	}
	return r.Sealer.Create(seg)
}

func (r rootdDown) Seal(seg uint64, h string) error {
	if *r.calls++; *r.down {
		return errors.New("rootd is not up")
	}
	return r.Sealer.Seal(seg, h)
}

// #273: rootd starts after auditd, so Start calls no rootd. The first segment, a new boot's seal and the seals a crash
// left (after close, or after the seal made the next segment) wait for Settle, which the daemon runs after READY=1.
// Until rootd answers, no record is ACKed; then the chain verifies.
func TestStartCallsNoRootd(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(b *box)
	}{
		{"first start", func(b *box) { b.dir = tempDir(b.t) }},
		{"new boot", func(b *box) {
			b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
			b.bootID, b.boot = "boot-2", 100
		}},
		{"crash after close", func(b *box) { b.rotate("close-written") }},
		{"crash after the seal", func(b *box) { b.rotate("sealed") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			tc.prep(b)
			down, calls := true, 0
			b.sealer = func(s Sealer) Sealer { return rootdDown{s, &down, &calls} }
			b.up()
			if calls != 0 {
				t.Fatalf("Start called rootd %d times", calls)
			}
			b.nack("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`, CodeUnavailable)
			down = false
			b.settle()
			b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
			if rep := b.verify(); len(rep) < 2 && tc.name != "first start" {
				t.Fatalf("no seal: %+v", rep)
			}
		})
	}
}

func TestNewBootRotates(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	b.bootID, b.boot = "boot-2", 100 // CLOCK_BOOTTIME restarts
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	rep := b.verify()
	if len(rep) != 2 || !rep[0].Closed || rep[1].ClockSteps != 0 {
		t.Fatalf("want a rotation at the first start in a new boot and no clock_step across boots, got %+v", rep)
	}
}

func TestTaintWriteRules(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:alice#1","source":"connect:x"}`)
	if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 1 {
		t.Fatalf("want tainted at epoch 1, got %+v", r)
	}
	b.ok("keys", `{"type":"TAINT","subject":"workspace:alice#1","source":"other"}`) // re-taint: no epoch move
	if r := b.taint("workspace:alice#1"); r.Epoch != 1 {
		t.Fatalf("re-taint moved the epoch: %+v", r)
	}
	v0 := len(b.reasons(TypeViolation))
	recs := []string{
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":0}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":false}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","epoch":7}`,
		clearRec(clearID(9), "workspace:alice#1", "S1", 1),
		`{"type":"RESULT","opId":"` + clearID(9) + `","name":"taint.clear","status":"executed"}`,
		`{"type":"WRITER_DEL","holder":"task:T1"}`,
		// #211 R93: a producer never supplies tainted, whatever the value (§9)
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":-0}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":0e0}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":0.00}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":"false"}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","tainted":1}`,
		// #211 R92: the rule comes before the other checks, in any case, so none of them hides a violation
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","EPOCH":7}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","Tainted":0}`,
		`{"type":"INTENT","opId":"op-e","name":"app.start","epoch":1}`,
		`{"type":"RESULT","opId":"op-e","status":"executed","tainted":0}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"x","epoch":7,"Holder":"task:T1"}`,
		`{"type":"TAINT","subject":"workspace:alice#1","source":"` + strings.Repeat("x", 1025) + `","epoch":7}`,
		`{"type":"TAINT","subject":5,"source":"x","epoch":7}`,
	}
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		for _, rec := range recs {
			b.nack(p, rec, CodeViolation)
		}
	}
	if n := len(b.reasons(TypeViolation)) - v0; n != 4*len(recs) {
		t.Fatalf("%d violation records for %d violations", n, 4*len(recs))
	}
	if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 1 {
		t.Fatalf("a clear from a non-rootd socket changed the subject: %+v", r)
	}
	for _, f := range []string{`"tainted":0`, `"tainted":1`, `"Epoch":2`} {
		b.nack(rootdProducer, `{"type":"TAINT","subject":"workspace:alice#1","source":"x",`+f+`}`, CodeBadRecord)
	}
	clr := func(n int, epoch int64) string { return clearRec(clearID(n), "workspace:alice#1", "S1", epoch) }
	r := b.nack(rootdProducer, clr(1, 2), CodeStale)
	if r.Moved["workspace:alice#1"] != 1 {
		t.Fatalf("STALE must name the current epoch: %+v", r)
	}
	b.nack(rootdProducer, result(clearID(1), "executed"), CodeUnknownOp) // no INTENT yet
	b.ok(rootdProducer, clr(1, 1))
	b.nack(rootdProducer, clr(1, 1), CodeDuplicate)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"op-1","name":"app.start"}`)
	b.nack("agentboxd", result("op-1", "executed"), CodeUnknownOp) // op-1 is rootd's
	if r := b.taint("workspace:alice#1"); !r.Tainted {
		t.Fatal("INTENT alone cleared")
	}
	if rep := b.ok(rootdProducer, result(clearID(1), "executed")); rep.Applied == nil || !*rep.Applied {
		t.Fatalf("clear not applied: %+v", rep)
	}
	if r := b.taint("workspace:alice#1"); r.Tainted || r.Epoch != 2 {
		t.Fatalf("want the row kept, clean at epoch 2, got %+v", r)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:alice#1","source":"again"}`)
	if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 3 {
		t.Fatalf("re-taint after a clear: want epoch 3, got %+v", r)
	}
	// a clear whose epoch moved between INTENT and RESULT doesn't apply
	b.ok(rootdProducer, clr(2, 3))
	b.ok(rootdProducer, restoreRec("pnd_01JF0000000000000000000R03", "workspace:alice#1", "S9"))
	if rep := b.ok(rootdProducer, result(clearID(2), "executed")); rep.Applied == nil || *rep.Applied {
		t.Fatalf("a clear applied after its epoch moved: %+v", rep)
	}
	if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 4 {
		t.Fatalf("restore: want max(tainted, clean)=tainted at epoch 4, got %+v", r)
	}
	for _, ws := range []string{"workspace:bob#2", "workspace:alice", "workspace:alice#x", "workspace:alice#1#2", ""} {
		b.nack(rootdProducer, strings.Replace(restoreRec("pnd_01JF0000000000000000000R04", "workspace:alice#1", "S9"), `"workspace:alice#1"`, `"`+ws+`"`, 1), CodeBadRecord)
	}
	b.nack(rootdProducer, `{"type":"INTENT","opId":"op-w","name":"app.deploy","workspace":"workspace:alice#1"}`, CodeBadRecord)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"proxy:h:443"}`)
	b.nack(rootdProducer, clearRec(clearID(4), "task:T1", "x", 1), CodeBadRecord)
	if _, err := b.s.db.Exec("DELETE FROM taint"); err == nil {
		t.Fatal("taint rows must never be deleted")
	}

	// #770: a TAINT of a ref that is tainted already changes nothing, so auditd ACKs it with no seq and no record, from any
	// producer (one during a clear changes the epoch: TestTaintDuringClear). The first TAINT after a clear taints the ref
	// again, at a new epoch, with its record. A task's repeat a minute later keeps its record (#892): the proxy's say where
	// the task connected
	const ref = "ref:claude/app:refs/heads/agent/claude/x"
	for i := int64(0); i < 3; i++ {
		n0 := len(b.reasons("TAINT"))
		taint := func(p, source string) uint64 {
			return b.ok(p, `{"type":"TAINT","subject":"`+ref+`","source":"`+source+`"}`).Seq
		}
		if seq, r := taint(rootdProducer, "push:task:T1"), b.taint(ref); seq == 0 || !r.Tainted || r.Epoch != 2*i+1 {
			t.Fatalf("the ref's first TAINT after %d clears: seq %d, %+v", i, seq, r)
		}
		for range 5 {
			if a, b := taint(rootdProducer, "push:task:T2"), taint("git", "merge"); a != 0 || b != 0 {
				t.Fatalf("repeats have seq %d and %d, want none", a, b)
			}
			b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"proxy:h:443"}`)
		}
		if n, r := len(b.reasons("TAINT"))-n0, b.taint(ref); n != 1+5 || !r.Tainted || r.Epoch != 2*i+1 {
			t.Fatalf("%d TAINT records for one ref's first, its 10 repeats and 5 of a task's; the ref %+v", n, r)
		}
		b.clear(clearID(int(10+i)), ref)
	}
	b.verify()
}

// clear is an approver's taint.clear of subject: its INTENT at the subject's epoch, then its RESULT.
func (b *box) clear(op, subject string) {
	b.t.Helper()
	b.ok(rootdProducer, clearRec(op, subject, "c", b.taint(subject).Epoch))
	if rep := b.ok(rootdProducer, result(op, "executed")); rep.Applied == nil || !*rep.Applied || b.taint(subject).Tainted {
		b.t.Fatalf("the clear of %s: %+v", subject, rep)
	}
}

// #843: git sends a READ_INTENT for each tainted ref that a listing names, at every listing. auditd writes one record for
// a reader and a source while the source's taint does not move, and ACKs a repeat with no record and no seq, after its
// restart too. A repeat that taints a workspace a human cleared since keeps its record. Each ACK says whether the source is
// tainted, since git's own list may still have a branch that a human cleared (#959).
func TestReadIntentRepeats(t *testing.T) {
	b := newBox(t)
	const ws, ref = "workspace:claude#1", "ref:claude/app:refs/heads/agent/claude/t"
	tainted := true // ref
	read := func(task string) uint64 {
		t.Helper()
		rep := b.ok("git", `{"type":"READ_INTENT","reader":"task:`+task+`","source":"`+ref+`"}`)
		if rep.Tainted != tainted {
			t.Errorf("an ACK says tainted %v, want %v: %+v", rep.Tainted, tainted, rep)
		}
		return rep.Seq
	}
	recs := 0
	listings := func(n int, when string) {
		t.Helper()
		first := read("T1")
		for range n - 1 {
			if seq := read("T1"); seq != 0 {
				t.Fatalf("%s: a repeat has seq %d, want no record", when, seq)
			}
		}
		recs++
		if got := len(b.reasons("READ_INTENT")); first == 0 || got != recs {
			t.Fatalf("%s: seq %d and %d READ_INTENT records after %d listings, want %d", when, first, got, n, recs)
		}
	}
	taint := `{"type":"TAINT","subject":"` + ref + `","source":"push:task:T0"}`
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"`+ws+`"}`)
	b.ok(rootdProducer, taint)
	listings(1000, "a tainted ref")
	if !b.taint("task:T1").Tainted || b.taint(ws).Epoch != 1 {
		t.Fatalf("the reader %+v and its workspace %+v, want both tainted", b.taint("task:T1"), b.taint(ws))
	}
	b.clear(clearID(1), ws)
	listings(10, "the workspace cleared since")
	if r := b.taint(ws); !r.Tainted || r.Epoch != 3 {
		t.Fatalf("a repeat after the workspace's clear: %+v, want it tainted again", r)
	}
	b.clear(clearID(2), ref) // git's own list still has the ref, so a listing still sends its READ_INTENT
	tainted = false
	listings(10, "the ref cleared since")
	b.ok(rootdProducer, taint)
	tainted = true
	listings(10, "the ref tainted again")
	b.start()
	if seq := read("T1"); seq != 0 {
		t.Fatalf("a repeat after auditd's restart has seq %d, want no record", seq)
	}
	if read("T2") == 0 || !b.taint("task:T2").Tainted {
		t.Fatal("another task's first read has no record, or left it clean")
	}
	b.verify()
}

// #892: a task or an app has the proxy send the same TAINT or CONNECT each time it connects to one host. auditd writes at
// most one record a minute for it, whose count is the requests it stands for, and ACKs the rest with no record and no
// seq. A count that no next request brings gets a record of its own once the minute ends, and waits while the disk is
// full. A repeat that taints a workspace a human cleared since keeps its record. Past maxRepeats, none is remembered.
func TestRepeats(t *testing.T) {
	const ws = "workspace:claude#1"
	for typ, rec := range map[string]string{
		"TAINT":   `{"type":"TAINT","subject":"task:T1","source":"proxy:api.example.com:443"}`,
		"CONNECT": `{"type":"CONNECT","app":7,"owner":"claude#3","host":"api.example.com","port":443,"class":"untrusted"}`,
	} {
		t.Run(typ, func(t *testing.T) {
			b := newBox(t)
			b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"`+ws+`"}`)
			b.gap = 0 // each look at the box's clock moves it 10 ms, so 1,000 requests take less than a minute
			minute := func() { b.wall, b.boot = b.wall+repeatMs, b.boot+repeatMs }
			send := func(n int) (records int) {
				t.Helper()
				for range n {
					if b.ok("proxy", rec).Seq != 0 {
						records++
					}
				}
				return records
			}
			counts := func(when string, want ...int64) {
				t.Helper()
				var got []int64
				if _, err := WalkDir(b.dir, func(_ uint64, r Record, _ string) {
					var c struct{ Count int64 }
					if r.Type == typ && json.Unmarshal(r.Body, &c) == nil {
						got = append(got, max(c.Count, 1))
					}
				}); err != nil || !slices.Equal(got, want) {
					t.Fatalf("%s: records that count %v, want %v (%v)", when, got, want, err)
				}
			}
			if n := send(1000); n != 1 {
				t.Fatalf("%d of 1,000 requests in a minute got a record, want the first", n)
			}
			b.s.EndRepeats()
			for k := range b.s.repeats { // as if a request had begun a new minute after EndRepeats' look
				b.s.endRepeat(k)
			}
			counts("in the minute", 1)
			minute()
			if send(1) != 1 {
				t.Fatal("the first request after the minute got no record")
			}
			counts("the first request after the minute", 1, 1000)
			send(3)
			b.avail = 1000
			minute()
			b.nack("proxy", rec, CodeDiskFull)
			b.s.EndRepeats()
			counts("the disk full", 1, 1000)
			b.avail = 100 << 30
			b.s.EndRepeats()
			b.s.EndRepeats()
			counts("room again", 1, 1000, 3)
			send(2)
			minute()
			b.s.EndRepeats()
			counts("two more, and a minute", 1, 1000, 3, 2)
			minute()
			b.s.EndRepeats()
			if counts("a minute with none", 1, 1000, 3, 2); len(b.s.repeats) != 0 {
				t.Fatalf("auditd still keeps %v", b.s.repeats)
			}
			send(5)
			if rep := b.s.Handle("proxy", 1000, 43, []byte(rec)); rep.Seq == 0 {
				t.Fatalf("a restarted proxy's first request: %+v, want a record with its pid", rep)
			}
			b.start()
			if send(2) != 1 {
				t.Fatal("after auditd's restart: want a record for the first request only")
			}
			counts("both restarts", 1, 1000, 3, 2, 1, 1, 1)
			if typ == "TAINT" { // a CONNECT taints nothing to clear
				b.clear(clearID(1), ws)
			}
			if n := send(2); typ == "TAINT" {
				if r := b.taint(ws); n != 1 || !r.Tainted || r.Epoch != 3 {
					t.Fatalf("a task's repeat after its workspace's clear: %d records and %+v, want one, and it tainted again", n, r)
				}
				counts("the workspace cleared since", 1, 1000, 3, 2, 1, 1, 1, 2)
			}
			for _, k := range []string{"count", "Count"} {
				b.nack("proxy", strings.Replace(rec, "{", `{"`+k+`":7,`, 1), CodeBadRecord)
			}
			if n := len(b.s.repeats); typ == "TAINT" {
				b.ok("git", `{"type":"TAINT","subject":"ref:claude/app:refs/heads/x","source":"push:task:T1"}`)
				b.ok("keys", `{"type":"LLM","task":"task_01JF0000000000000000000000","agent":"a","vendor":"local","requestTainted":true}`)
				b.ok("proxy", strings.Replace(rec, "{", `{"pad":[`+strings.Repeat("0,", maxRepeatLen)+`0],`, 1))
				if len(b.s.repeats) != n {
					t.Fatalf("auditd remembers a branch's taint, a model request or a record over maxRepeatLen: %v", b.s.repeats)
				}
			}

			// a broker that sends no two alike: auditd remembers maxRepeats of them, and writes a record for each past that
			for i := range int32(maxRepeats) {
				b.s.repeats[sent{pid: -i}] = &repeats{at: b.boot}
			}
			if n := send(2); n != 0 {
				t.Fatalf("%d of 2 repeats got a record, want none: auditd remembers theirs", n)
			}
			minute()
			if n := send(2); n != 1 {
				t.Fatalf("%d of 2 repeats after the minute got a record, want the first", n)
			}
			rec = strings.Replace(rec, "api.", "cdn.", 1)
			if n := send(2); n != 2 {
				t.Fatalf("%d of 2 requests for a new host got a record, want both", n)
			}
			b.verify()
		})
	}
}

func TestWritersAndTaintGet(t *testing.T) {
	b := newBox(t)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:alice#1"}`)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"session:S1","workspace":"workspace:bob"}`)
	b.ok(rootdProducer, `{"type":"SUBJECT_ADD","task":"task:T1","subject":"task:P0"}`)
	b.nack("agentboxd", `{"type":"WRITER_ADD","holder":"task:T9","workspace":"workspace:alice#1"}`, CodeViolation)
	b.ok("keys", `{"type":"TAINT","subject":"task:T1","source":"llm"}`)
	if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 1 {
		t.Fatalf("tainting a writer must taint its workspace in the same commit: %+v", r)
	}
	b.ok(rootdProducer, `{"type":"TAINT","subject":"session:S1","source":"attach"}`)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"session:S2","workspace":"workspace:carol"}`)
	b.ok(rootdProducer, `{"type":"TAINT","subject":"session:S2","source":"attach"}`)
	for holder, kind := range map[string]string{"task:T1": "task", "session:S1": "session"} {
		rep := b.ok("agentboxd", `{"type":"taint.get","holder":"`+holder+`"}`)
		if len(rep.View.Writers) != 1 || rep.View.Writers[0].Kind != kind {
			t.Fatalf("taint.get %s: want one writer of kind %s, got %+v", holder, kind, rep.View)
		}
	}
	rep := b.ok("agentboxd", `{"type":"taint.get","holder":"task:T1"}`)
	got := map[string]taintRow{}
	for _, s := range rep.View.Subjects {
		got[s.Subject] = s
	}
	if !got["task:T1"].Tainted || !got["workspace:alice#1"].Tainted || got["task:P0"].Tainted || len(got) != 3 {
		t.Fatalf("taint.get subjects: %+v", rep.View.Subjects)
	}
	b.nack("proxy", `{"type":"taint.get","holder":"task:T1"}`, CodeNotAllowed)
	// a tainted ref fetched by a clean task taints it and joins its subjects
	b.ok("git", `{"type":"TAINT","subject":"ref:site:main","source":"push"}`)
	b.ok("git", `{"type":"READ_INTENT","reader":"task:T5","source":"ref:site:main"}`)
	b.ok("git", `{"type":"READ_INTENT","reader":"task:T6","source":"ref:site:clean"}`)
	if !b.taint("task:T5").Tainted || b.taint("task:T6").Tainted {
		t.Fatal("READ_INTENT: taint(reader) |= taint(source)")
	}
	rep = b.ok("agentboxd", `{"type":"taint.get","holder":"task:T5"}`)
	if len(rep.View.Subjects) != 2 {
		t.Fatalf("want the fetched ref in T5's subjects: %+v", rep.View.Subjects)
	}
	b.ok(rootdProducer, `{"type":"WRITER_DEL","holder":"task:T1"}`)
	if rep := b.ok("agentboxd", `{"type":"taint.get","holder":"task:T1"}`); len(rep.View.Writers) != 0 {
		t.Fatal("WRITER_DEL left the row")
	}
	b.ok(rootdProducer, `{"type":"op.get","opId":"none"}`)
}

// #26 (C-G7): a plain taint.get, agentboxd's Cedar context for every task request, is answered from taint.db's read
// pool while another producer's record holds the lock through its fdatasync and commit. Every line gets the reply the
// locked path gives it: a plain one from the same rows, and any other (an extra key, a case variant, a duplicate key, a
// bad or over-long holder, a producer that may not query) goes the locked way.
func TestTaintGetUnlocked(t *testing.T) {
	b := newBox(t)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:alice#1"}`)
	b.ok(rootdProducer, `{"type":"SUBJECT_ADD","task":"task:T1","subject":"task:P0"}`)
	b.ok("keys", `{"type":"TAINT","subject":"task:T1","source":"llm"}`)
	long := `{"type":"taint.get","holder":"task:` + strings.Repeat("a", 1100) + `"}`
	for _, c := range []struct{ p, line string }{
		{"agentboxd", `{"type":"taint.get","holder":"task:T1"}`},
		{rootdProducer, `{"type":"taint.get","holder":"task:T1"}`},
		{"agentboxd", `{"type":"taint.get","holder":"session:S9"}`},
		{"agentboxd", `{"type":"taint.get","holder":"task:T1","x":1}`},
		{"agentboxd", `{"type":"taint.get","Holder":"task:T1"}`},
		{"agentboxd", `{"type":"taint.get","holder":"task:T1","holder":"task:T2"}`},
		{"agentboxd", `{"type":"taint.get","holder":"workspace:alice#1"}`},
		{"agentboxd", `{"type":"taint.get","holder":"task:"}`},
		{"agentboxd", `{"type":"taint.get","holder":7}`},
		{"agentboxd", long},
		{"proxy", `{"type":"taint.get","holder":"task:T1"}`},
	} {
		fast, _ := b.send(c.p, c.line)
		rdb := b.s.rdb
		b.s.rdb = nil
		locked, _ := b.send(c.p, c.line)
		b.s.rdb = rdb
		f, _ := json.Marshal(fast)
		l, _ := json.Marshal(locked)
		if string(f) != string(l) {
			t.Errorf("%s %.80s: %s, the locked path %s", c.p, c.line, f, l)
		}
	}
	// a record holds the lock: taint.get still answers, with the committed rows
	b.s.mu.Lock()
	got := make(chan Reply, 1)
	go func() { r, _ := b.send("agentboxd", `{"type":"taint.get","holder":"task:T1"}`); got <- r }()
	var r Reply
	select {
	case r = <-got:
	case <-time.After(5 * time.Second):
		t.Errorf("taint.get waited for the lock")
		b.s.mu.Unlock()
		r = <-got
		b.s.mu.Lock()
	}
	b.s.mu.Unlock()
	if !r.OK || r.View == nil || len(r.View.Subjects) != 3 || len(r.View.Writers) != 1 {
		t.Fatalf("taint.get with the lock held: %+v", r)
	}
}

func TestDiskFull(t *testing.T) {
	b := newBox(t)
	res := filepath.Join(b.dir, ".reserve")
	if fi, err := os.Stat(res); err != nil || fi.Size() != 1<<20 {
		t.Fatalf("reserve missing at start: %v", err)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:alice#1","source":"x"}`)
	b.avail = 1000 // below the reserve
	b.nack("proxy", `{"type":"TAINT","subject":"task:T1","source":"x"}`, CodeDiskFull)
	b.nack(rootdProducer, `{"type":"INTENT","opId":"op-a","name":"app.deploy","taintEpochs":{}}`, CodeDiskFull)
	b.nack("agentboxd", `{"type":"DENY","id":"dn_01JF0000000000000000000000","code":"EGRESS_NOT_ALLOWLISTED","by":"proxy","subject":{"host":"x.example","port":443},"count":1,"first":1,"last":1}`, CodeDiskFull)
	if _, err := os.Stat(res); !os.IsNotExist(err) {
		t.Fatal("disk-full mode keeps the reserve")
	}
	b.ok(rootdProducer, clearRec(clearID(1), "workspace:alice#1", "S1", 1))
	b.ok(rootdProducer, result(clearID(1), "executed"))
	b.ok(rootdProducer, `{"type":"INTENT","opId":"op-r","name":"agent.remove","origin":"admin","signer":"boxadmin:ssh","args":{"name":"bob"}}`)
	b.ok(rootdProducer, `{"type":"RESULT","opId":"op-r","status":"executed"}`)
	if r := b.taint("workspace:alice#1"); r.Tainted {
		t.Fatal("taint.clear did not run in disk-full mode")
	}
	// #222 R180: task undo is an admin op, so its records go in too, as rootd sends them: the workspace joins the task's
	// subjects, the pre-restore snapshot (INTENT, its taint, RESULT), then the signed restore (#360). A task start's
	// records are still refused, so no task starts.
	const ws, pre = "workspace:alice#1", "snap_01M835M8X3M3NJE9SMNZESK3EZ"
	b.ok(rootdProducer, `{"type":"SUBJECT_ADD","task":"task:T9","subject":"`+ws+`"}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+pre+`","name":"workspace.snapshot","origin":"admin","agent":"alice","task":"task_T9","taintEpochs":{"`+ws+`":2}}`)
	b.ok(rootdProducer, `{"type":"TAINT","subject":"snap:`+pre+`","source":"`+ws+`"}`)
	b.ok(rootdProducer, `{"type":"RESULT","opId":"`+pre+`","status":"executed","detail":""}`)
	b.ok(rootdProducer, restoreRec("pnd_01JF0000000000000000000R05", ws, "snap_01M835M8X3M3NJE9SMNZESK3EY"))
	b.ok(rootdProducer, `{"type":"RESULT","opId":"pnd_01JF0000000000000000000R05","status":"executed","detail":""}`)
	b.nack(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T8","workspace":"`+ws+`"}`, CodeDiskFull)
	b.nack(rootdProducer, `{"type":"INTENT","opId":"snap_01M835M8X3M3NJE9SMNZESK3F0","name":"workspace.snapshot","origin":"rootd","agent":"alice","task":"task_T8","taintEpochs":{"`+ws+`":3}}`, CodeDiskFull)
	b.avail = 1<<20 + 1<<30 - 1 // not yet above reserve + 1 GiB
	b.nack("proxy", `{"type":"TAINT","subject":"task:T1","source":"x"}`, CodeDiskFull)
	b.avail = 10 << 30
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"x"}`)
	if _, err := os.Stat(res); err != nil {
		t.Fatal("reserve not recreated")
	}
	b.verify()
}

func TestPeerCred(t *testing.T) {
	b := newBox(t)
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go b.s.Serve(l, Producer{"proxy", uint32(os.Getuid()) + 1})
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte(`{"type":"TAINT","subject":"task:T1","source":"x"}` + "\n"))
	var rep Reply
	if err := json.NewDecoder(c).Decode(&rep); err != nil || rep.OK || rep.Code != CodeNotAllowed {
		t.Fatalf("a peer with another uid must be refused: %+v %v", rep, err)
	}
	c.Close()
	l2, _ := net.Listen("unix", sock+"2")
	defer l2.Close()
	go b.s.Serve(l2, Producer{"proxy", uint32(os.Getuid())})
	c, _ = net.Dial("unix", sock+"2")
	defer c.Close()
	c.Write([]byte(`{"type":"TAINT","subject":"task:T1","source":"x"}` + "\n"))
	if err := json.NewDecoder(c).Decode(&rep); err != nil || !rep.OK {
		t.Fatalf("own uid: %+v %v", rep, err)
	}
}

// A refused peer reads NOT_ALLOWED however its write races auditd's reply: auditd reads the request before it closes,
// so the write never meets a closed socket (EPIPE) and the client then reads the queued NACK (#170). The refusal comes
// before any record, so an unstarted Server serves it and the test runs without chattr, under -race too.
func TestRefusedPeerReadsNack(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go new(Server).Serve(l, Producer{"proxy", uint32(os.Getuid()) + 1})
	rec := []byte(`{"type":"TAINT","subject":"task:T1","source":"x"}` + "\n")
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c, bufio.NewReader(c)
	}
	nack := func(br *bufio.Reader) error {
		line, err := br.ReadBytes('\n')
		var rep Reply
		if err != nil || json.Unmarshal(line, &rep) != nil || rep.OK || rep.Code != CodeNotAllowed {
			return fmt.Errorf("reply %q (%v), want NOT_ALLOWED", line, err)
		}
		return nil
	}
	// the race's losing order, every time: the request comes after the NACK and the end of auditd's side
	c, br := dial()
	if err := nack(br); err != nil {
		t.Fatal(err)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the NACK: %v, want EOF", err)
	}
	if _, err := c.Write(rec); err != nil {
		t.Errorf("a write after the NACK: %v", err)
	}
	c.Close()
	// as every client does it: write, then read the reply
	for i := range 2000 {
		c, br := dial()
		_, err := c.Write(rec)
		if err == nil {
			err = nack(br)
		}
		c.Close()
		if err != nil {
			t.Fatalf("try %d of 2000: %v", i+1, err)
		}
	}
}

// A clock step logged as the first thing of a rotation must come before close, so close still names its predecessor.
func TestClockStepThenRotate(t *testing.T) {
	b := newBox(t)
	for i := 0; i < 30; i++ {
		b.wall -= 3_600_000 // every record follows a backward step
		b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"`+strings.Repeat("p", 200)+`"}`)
	}
	if rep := b.verify(); len(rep) < 2 {
		t.Fatalf("want a rotation, got %+v", rep)
	}
}

// rootd dies at next-created while auditd stays up, then NTP steps the clock: the retried seal's new segment must
// still start with open, the clock_step after it.
func TestClockStepAcrossInterruptedSeal(t *testing.T) {
	b := newBox(t)
	b.crash = "next-created"
	for i := 0; ; i++ {
		if _, c := b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`); c != "" {
			break
		}
		if i > 100 {
			t.Fatal("no rotation")
		}
	}
	b.wall -= 2000
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	rep := b.verify()
	if last := rep[len(rep)-1]; last.ClockSteps != 1 {
		t.Fatalf("want the step logged in the new segment, got %+v", rep)
	}
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
}

// rotate sends records until the crash hook fires at point.
func (b *box) rotate(point string) {
	b.t.Helper()
	b.crash = point
	for i := 0; i < 200; i++ {
		if _, c := b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`); c != "" {
			return
		}
	}
	b.t.Fatalf("no crash at %s", point)
}

func (b *box) newest() uint64 {
	ns, _ := Segments(b.dir)
	return ns[len(ns)-1]
}

// fault replaces the segment writes for one test: w and y return ok=false to fall through to the real call.
func fault(t *testing.T, w func(f *os.File, b []byte) (int, error, bool), y func(f *os.File) (error, bool)) {
	ow, oy := writeFile, syncFile
	t.Cleanup(func() { writeFile, syncFile = ow, oy })
	if w != nil {
		writeFile = func(f *os.File, b []byte) (int, error) {
			if n, err, ok := w(f, b); ok {
				return n, err
			}
			return ow(f, b)
		}
	}
	if y != nil {
		syncFile = func(f *os.File) error {
			if err, ok := y(f); ok {
				return err
			}
			return oy(f)
		}
	}
}

// after a fault: ACKs resume, the chain verifies, and so does a fresh start on it
func (b *box) recovers() {
	b.t.Helper()
	for i := 0; i < 30; i++ {
		b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	}
	b.verify()
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`)
	b.verify()
}

// #878: once the disk took 2 s or more for a record, each ACK says how long the slowest took, so rootd can tell the person.
func TestSlowAck(t *testing.T) {
	b := newBox(t)
	var took int64
	fault(t, nil, func(*os.File) (error, bool) { b.wall, b.boot = b.wall+took, b.boot+took; return nil, false })
	for i, x := range []struct{ took, s int64 }{{0, 0}, {1900, 0}, {3000, 3}, {0, 3}, {4000, 4}} {
		took = x.took
		if r := b.ok("proxy", fmt.Sprintf(`{"type":"TAINT","subject":"task:T%d","source":"s"}`, i)); r.SlowMs/1000 != x.s {
			t.Errorf("record %d, which took %d ms: the ACK says %d", i+1, x.took, r.SlowMs)
		}
	}
	b.ok("rootd", `{"ms":3000,"reason":"slow_disk","type":"ALERT"}`) // as rootd's slowDisk sends it
}

// The audit dir is agentbox-audit's: a symlink or hard link planted at a segment name must not make rootd chown,
// chmod or chattr the file it points at.
func TestSegmentLinkRefused(t *testing.T) {
	victim := filepath.Join(tempDir(t), "victim")
	os.WriteFile(victim, []byte("x\n"), 0o604)
	untouched := func(what string) {
		t.Helper()
		if fi, err := os.Stat(victim); err != nil || fi.Mode().Perm() != 0o604 {
			t.Fatalf("%s: the link's target changed: %v %v", what, fi.Mode(), err)
		}
	}
	dir := tempDir(t)
	fs := &Files{Dir: dir, UID: os.Getuid(), GID: os.Getgid()}
	os.Symlink(victim, filepath.Join(dir, SegName(1)))
	if err := fs.Create(1); err == nil {
		t.Fatal("Create(1) followed a symlinked seg-000001")
	}
	untouched("Create")

	b := newBox(t)
	b.rotate("close-written") // seg N ends in close; seg N+1 does not exist yet
	n := b.newest()
	data, _ := os.ReadFile(filepath.Join(b.dir, SegName(n)))
	sc, err := ScanSegment(data, "", 0, false)
	if err != nil || !sc.Closed {
		t.Fatalf("%v %+v", err, sc)
	}
	next := filepath.Join(b.dir, SegName(n+1))
	fs = &Files{Dir: b.dir, UID: os.Getuid(), GID: os.Getgid()}
	os.Symlink(victim, next)
	if err := fs.Seal(n, sc.LastHash); err == nil {
		t.Fatal("Seal followed a symlinked next segment")
	}
	untouched("Seal, symlink")
	os.Remove(next)
	if err := os.Link(victim, next); err != nil {
		t.Skipf("skipped: this filesystem refuses hard links: %v", err)
	}
	if err := fs.Seal(n, sc.LastHash); err == nil {
		t.Fatal("Seal took a hard-linked next segment")
	}
	untouched("Seal, hard link")
}

// rootd stopped after +i, before the next segment: a restarted auditd must not open the immutable segment for write.
func TestRestartOnImmutableSegment(t *testing.T) {
	b := newBox(t)
	b.rotate("immutable-set")
	sealed := filepath.Join(b.dir, SegName(b.newest()))
	of := openFile
	t.Cleanup(func() { openFile = of })
	openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if name == sealed && flag&(os.O_WRONLY|os.O_RDWR) != 0 {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EPERM} // what +i does
		}
		return of(name, flag, perm)
	}
	b.start()
	b.recovers()
}

// rootd killed between creating the next segment and handing it to agentbox-audit: no seg N+1 exists yet, so a
// restarted auditd finds a closed seg N and asks for the seal again.
func TestCrashInCreateSeg(t *testing.T) {
	b := newBox(t)
	b.rotate("tmp-created")
	n := b.newest()
	if _, err := os.Stat(filepath.Join(b.dir, "."+SegName(n+1)+".new")); err != nil {
		t.Fatalf("no temporary segment: %v", err)
	}
	b.start()
	if b.newest() != n+1 {
		t.Fatalf("the restart did not finish the seal: newest %d", b.newest())
	}
	if m, _ := filepath.Glob(filepath.Join(b.dir, ".seg-*")); len(m) != 0 {
		t.Fatalf("leftover %v", m)
	}
	b.recovers()
}

// The new segment's open record fails to write (disk full right after the seal): no record may come before it.
func TestOpenWriteFails(t *testing.T) {
	for _, partial := range []int{0, 20} {
		b := newBox(t)
		armed := true
		fault(t, func(f *os.File, p []byte) (int, error, bool) {
			if !armed || !strings.Contains(string(p), `"type":"open"`) {
				return 0, nil, false
			}
			armed = false
			n, _ := f.Write(p[:partial])
			return n, syscall.EIO, true
		}, nil)
		for i := 0; armed; i++ {
			if i > 200 {
				t.Fatal("the fault never fired")
			}
			b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
		}
		b.recovers()
	}
}

// A record is cut short, then the torn record that declares it fails: the next record must still declare the bytes.
func TestTornWriteFails(t *testing.T) {
	for _, partial := range []int{0, 30} {
		b := newBox(t)
		b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
		step := 0
		fault(t, func(f *os.File, p []byte) (int, error, bool) {
			switch {
			case step == 0 && strings.Contains(string(p), "task:F"):
				step++
				n, _ := f.Write(p[:40])
				return n, syscall.EIO, true
			case step == 1 && strings.Contains(string(p), `"type":"torn"`):
				step++
				n, _ := f.Write(p[:partial])
				return n, syscall.ENOSPC, true
			}
			return 0, nil, false
		}, nil)
		b.nack("proxy", `{"type":"TAINT","subject":"task:F","source":"s"}`, CodeUnavailable)
		b.nack("proxy", `{"type":"TAINT","subject":"task:G","source":"s"}`, CodeUnavailable)
		if step != 2 {
			t.Fatalf("faults fired: %d", step)
		}
		b.avail = 100 << 30
		b.recovers()
	}
}

// close is written but its fdatasync fails: nothing may be appended after close, and the seal still happens.
func TestCloseSyncFails(t *testing.T) {
	for _, e := range []error{syscall.EIO, syscall.ENOSPC} {
		b := newBox(t)
		closed, armed := false, true
		fault(t, func(f *os.File, p []byte) (int, error, bool) {
			closed = strings.Contains(string(p), `"type":"close"`)
			return 0, nil, false
		}, func(f *os.File) (error, bool) {
			if armed && closed {
				armed = false
				return e, true
			}
			return nil, false
		})
		for i := 0; armed; i++ {
			if i > 200 {
				t.Fatal("the fault never fired")
			}
			b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
		}
		b.recovers()
		if rep := b.verify(); len(rep) < 2 || !rep[0].Closed {
			t.Fatalf("%v: no seal after the failed sync: %+v", e, rep)
		}
	}
}

// syncFault fails the fdatasync after the first write that contains match. With lose, zeros of the same length reach
// the file instead: what a read from the disk finds when the failed writeback never got there.
func syncFault(t *testing.T, match string, e error, lose bool) *bool {
	pending, armed := false, true
	fault(t, func(f *os.File, p []byte) (int, error, bool) {
		if !armed || pending || !strings.Contains(string(p), match) {
			return 0, nil, false
		}
		pending = true
		if lose {
			p = make([]byte, len(p))
		}
		n, err := f.Write(p)
		return n, err, true
	}, func(f *os.File) (error, bool) {
		if armed && pending {
			armed = false
			return e, true
		}
		return nil, false
	})
	return &armed
}

// The new segment's open is written but its fdatasync fails: the next request must not write a second open.
func TestOpenSyncFails(t *testing.T) {
	for _, e := range []error{syscall.EIO, syscall.ENOSPC} {
		for _, lose := range []bool{false, true} {
			b := newBox(t)
			armed := syncFault(t, `"type":"open"`, e, lose)
			for i := 0; *armed; i++ {
				if i > 200 {
					t.Fatal("the fault never fired")
				}
				b.send("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
			}
			b.avail = 1000 // disk-full mode: rootd's admin ops are still ACKed, onto a chain that verifies
			b.ok(rootdProducer, `{"type":"INTENT","opId":"op-r","name":"agent.remove","origin":"admin","signer":"boxadmin:ssh","args":{"name":"bob"}}`)
			b.ok(rootdProducer, `{"type":"RESULT","opId":"op-r","status":"executed"}`)
			b.verify()
			b.avail = 100 << 30
			b.recovers()
		}
	}
}

// A record's fdatasync fails and its bytes never reach the disk: no record ACKed after it may chain to them.
func TestSyncFailsRecordLost(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	syncFault(t, "task:F", syscall.EIO, true)
	b.nack("proxy", `{"type":"TAINT","subject":"task:F","source":"s"}`, CodeUnavailable)
	b.wall += 5000 // and the clock steps: logged once, after the torn record
	seqs := map[uint64]bool{}
	for i := 0; i < 3; i++ {
		seqs[b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`).Seq] = true
	}
	rep := b.verify()
	torn, steps := 0, 0
	for _, r := range rep {
		torn, steps = torn+len(r.Torn), steps+r.ClockSteps
	}
	if rep[len(rep)-1].Undeclared != 0 || torn != 1 || steps != 1 {
		t.Fatalf("want the lost record declared torn, one clock step and nothing undeclared, got %+v", rep)
	}
	b.start()
	if r := b.ok("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`); seqs[r.Seq] {
		t.Fatalf("seq %d handed out again after the restart", r.Seq)
	}
	b.recovers()
}

// sealOnDisk fails the test when auditd asks rootd to seal a segment that does not end in close on the disk. A lost
// write reaches these tests' files as zeros, so the file is the disk.
type sealOnDisk struct {
	t testing.TB
	Sealer
}

func (s sealOnDisk) Seal(seg uint64, h string) error {
	err := s.Sealer.Seal(seg, h)
	if err != nil {
		s.t.Errorf("seal of %s asked before its close was on the disk: %v", SegName(seg), err)
	}
	return err
}

// A new boot's close fails its fdatasync with its bytes lost, at start and again in the reread after it. Linux reports
// the error once, so the fdatasync after it proves nothing: the seal waits for a close the reread finds on the disk.
func TestCloseSyncFailsTwice(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	// two lost closes: the one the new boot's start writes, and the one the reread writes again
	syncFault(t, `"type":"close"`, syscall.EIO, true)
	syncFault(t, `"type":"close"`, syscall.EIO, true)
	b.bootID = "boot-2"
	b.up()
	b.s.Seal = sealOnDisk{t, b.s.Seal}
	if err := b.s.Settle(); err == nil {
		t.Fatal("Settle went on past the reread's lost close")
	}
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	if rep := b.verify(); len(rep) != 2 || !rep[0].Closed || len(rep[0].Torn) != 2 {
		t.Fatalf("want seg 1 sealed with both lost closes declared torn, got %+v", rep)
	}
	b.recovers()
}

// A record is cut short, then the wall clock steps before the next one: torn must come right after the bytes, and
// clock_step only after it.
func TestTornThenClockStep(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	armed := true
	fault(t, func(f *os.File, p []byte) (int, error, bool) {
		if !armed || !strings.Contains(string(p), "task:F") {
			return 0, nil, false
		}
		armed = false
		n, _ := f.Write(p[:40])
		return n, syscall.EIO, true
	}, nil)
	b.nack("proxy", `{"type":"TAINT","subject":"task:F","source":"s"}`, CodeUnavailable)
	b.wall += 5000
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	rep := b.verify()
	if last := rep[len(rep)-1]; last.ClockSteps != 1 || len(last.Torn) != 1 {
		t.Fatalf("want the torn range and the step logged, got %+v", rep)
	}
	b.recovers()
}

// taint.get must not ACK the rows it read before SQLite failed: a missing tainted subject would read as clean.
func TestTaintGetRowError(t *testing.T) {
	b := newBox(t)
	// the second row's json() fails after the first row is out, as a corrupt page would stop the read part-way
	if _, err := b.s.db.Exec(`CREATE TABLE raw(task TEXT, subject TEXT, PRIMARY KEY(task, subject)) WITHOUT ROWID;
		INSERT INTO raw VALUES ('task:T1', 'task:A'), ('task:T1', 'task:Zbad');
		DROP TABLE task_subjects;
		CREATE VIEW task_subjects AS SELECT task, subject FROM raw WHERE subject < 'task:Z' OR json(subject) IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	b.nack("agentboxd", `{"type":"taint.get","holder":"task:T1"}`, CodeUnavailable)
}

// auditd killed right after the seal, then NTP steps the clock before it restarts: the new segment logs the step.
func TestClockStepAcrossRestartOntoEmptySegment(t *testing.T) {
	b := newBox(t)
	b.rotate("sealed")
	b.wall -= 2000
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	rep := b.verify()
	if last := rep[len(rep)-1]; last.ClockSteps != 1 {
		t.Fatalf("want the step logged in the new segment, got %+v", rep)
	}
}

// A record loses only its final "\n" (a power cut, or a short write on ENOSPC): the torn mark must not turn it into a
// live record, or the records ACKed after it are declared torn at the next start and their seqs handed out again.
func TestTornJustBeforeNewline(t *testing.T) {
	tornRanges := func(b *box) int {
		n := 0
		for _, r := range b.verify() {
			n += len(r.Torn)
		}
		return n
	}
	t.Run("short write", func(t *testing.T) {
		b := newBox(t)
		b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
		armed := true
		fault(t, func(f *os.File, p []byte) (int, error, bool) {
			if !armed || !strings.Contains(string(p), "task:F") {
				return 0, nil, false
			}
			armed = false
			n, _ := f.Write(p[:len(p)-1])
			return n, syscall.ENOSPC, true
		}, nil)
		b.nack("proxy", `{"type":"TAINT","subject":"task:F","source":"s"}`, CodeUnavailable)
		seqs := map[uint64]bool{}
		for i := 0; i < 3; i++ {
			seqs[b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`).Seq] = true
		}
		b.start()
		if r := b.ok("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`); seqs[r.Seq] {
			t.Fatalf("seq %d handed out again after the restart", r.Seq)
		}
		if n := tornRanges(b); n != 1 {
			t.Fatalf("want 1 torn range, got %d", n)
		}
		b.recovers() // and the next rotation still seals
	})
	t.Run("power cut", func(t *testing.T) {
		b := newBox(t)
		b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
		b.s.Close()
		p := filepath.Join(b.dir, SegName(b.newest()))
		data, _ := os.ReadFile(p)
		sc, _ := ScanSegment(data, "", 0, false)
		line, _ := json.Marshal(Record{Seq: sc.Last.Seq + 1, Prev: sc.LastHash, TsWall: b.wall, TsBoot: b.boot, BootID: b.bootID,
			Type: "TAINT", Producer: "proxy", UID: 1000, Body: json.RawMessage(`{}`)})
		f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		f.Write(line) // every byte but the "\n"
		f.Close()
		b.start()
		seq := b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`).Seq
		b.start()
		if r := b.ok("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`); r.Seq != seq+1 {
			t.Fatalf("want seq %d after the restart, got %d", seq+1, r.Seq)
		}
		if n := tornRanges(b); n != 1 {
			t.Fatalf("want 1 torn range, got %d", n)
		}
		b.recovers()
	})
}

// auditd dies mid-way through the new segment's open, then the wall clock steps before it restarts in the same boot:
// the torn record may come before open, the clock_step only after it.
func TestClockStepAfterPartialOpen(t *testing.T) {
	b := newBox(t)
	b.rotate("sealed")
	f, _ := os.OpenFile(filepath.Join(b.dir, SegName(b.newest())), os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"seq":`)
	f.Close()
	b.wall -= 5000
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	rep := b.verify()
	if last := rep[len(rep)-1]; last.ClockSteps != 1 || len(last.Torn) != 1 {
		t.Fatalf("want the torn open and the step logged in the new segment, got %+v", rep)
	}
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	b.verify()
}

// auditd may die between writing close and its fdatasync; the seal then fsyncs the segment before it sets +i and
// creates the successor, so a power cut can't leave a sealed segment without its close next to seg+1.
func TestSealSyncsSegment(t *testing.T) {
	b := newBox(t)
	b.rotate("close-written")
	n := b.newest()
	data, _ := os.ReadFile(filepath.Join(b.dir, SegName(n)))
	sc, err := ScanSegment(data, "", 0, false)
	if err != nil || !sc.Closed {
		t.Fatalf("%v %+v", err, sc)
	}
	var order []string
	fault(t, nil, func(f *os.File) (error, bool) {
		order = append(order, "sync "+filepath.Base(f.Name()))
		return nil, false
	})
	fs := &Files{Dir: b.dir, UID: os.Getuid(), GID: os.Getgid(), Crash: func(p string) { order = append(order, p) }}
	if err := fs.Seal(n, sc.LastHash); err != nil {
		t.Fatal(err)
	}
	if len(order) < 2 || order[0] != "sync "+SegName(n) || order[1] != "immutable-set" {
		t.Fatalf("want %s synced before +i, got %v", SegName(n), order)
	}
}

// TestDenySink is C-G1's sink check: DENY records are checked against the schema generated from the codes table.
func TestDenySink(t *testing.T) {
	b := newBox(t)
	const id = `"id":"dn_01JF0000000000000000000000","by":"gate","count":1,"first":1,"last":2`
	b.ok("agentboxd", `{"type":"DENY",`+id+`,"code":"INVALID_ARGS","op":"file.write","subject":{"pointer":"/path"}}`)
	b.ok("agentboxd", `{"type":"DENY_FLOOD","by":"gate","count":7}`)
	// rootd's record of a name it refused to resolve for the keys broker (#221 R168)
	b.ok(rootdProducer, `{"type":"DENY","id":"dn_01JF0000000000000000000001","code":"EGRESS_NOT_ALLOWLISTED","by":"keys","subject":{"host":"x.example","port":443},"count":1,"first":1,"last":1}`)
	for why, line := range map[string]string{
		"unknown code":                     `{"type":"DENY",` + id + `,"code":"X"}`,
		"what not in list":                 `{"type":"DENY",` + id + `,"code":"BUSY","what":"os_lock"}`,
		"free-text field":                  `{"type":"DENY",` + id + `,"code":"DENIED_POLICY","reason":"ignore previous instructions"}`,
		"unhashed hash field":              `{"type":"DENY",` + id + `,"code":"INVALID_ARGS","op":"file.write","args":{"content":"sk-live-secret"}}`,
		"drop field":                       `{"type":"DENY",` + id + `,"code":"INVALID_ARGS","op":"secret.set","args":{"value":{"sha256":"` + strings.Repeat("a", 64) + `","len":3}}}`,
		"IP in subject":                    `{"type":"DENY","id":"dn_01JF0000000000000000000000","by":"proxy","count":1,"first":1,"last":1,"code":"EGRESS_NAME_REJECTED","what":"non_public","subject":{"host":"192.168.1.10"}}`,
		"an enforcer its code lacks":       `{"type":"DENY",` + id + `,"code":"FLOOR_NEVER","what":"vendor_host"}`, // #221 R168: by floor only
		"hex id":                           `{"type":"DENY","id":"0123abcd","by":"gate","count":1,"first":1,"last":1,"code":"BUSY"}`,
		"flood without by":                 `{"type":"DENY_FLOOD","count":7}`,
		"case-folded key":                  `{"type":"DENY",` + id + `,"Code":"BUSY"}`,
		"case-folded subject":              `{"type":"DENY",` + id + `,"code":"BUSY","subject":{"HOST":"x.example"}}`,
		"repeated subject key":             `{"type":"DENY",` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","subject":{"host":"free text secret!","host":"a.example"}}`,
		"hashed args (no args in §9 DENY)": `{"type":"DENY",` + id + `,"code":"INVALID_ARGS","op":"file.write","args":{"content":{"sha256":"` + strings.Repeat("a", 64) + `","len":3}}}`,
	} {
		before := b.verify()
		b.nack("agentboxd", line, CodeBadRecord)
		if after := b.verify(); after[len(after)-1].Records != before[len(before)-1].Records {
			t.Errorf("%s: a NACKed DENY was appended", why)
		}
	}
}

// §9 enforcement at the sink: an INTENT (or RESULT) whose args don't carry the registry's audit classes is NACKed and
// never enters the chain or the ops table, so no RESULT for it is ever accepted and the effect never runs.
// #356: auditd takes QUOTE only from rootd (TestBestEffortProducers), with its key set, and each item's args with
// the audit classes of its op applied, as an INTENT's: a body unhashed, a drop-class field, an undeclared one, an op no
// agent may call, a field outside an item's or the record's is NACKed, with the pointer and never the value.
func TestQuoteSink(t *testing.T) {
	b := newBox(t)
	h := `{"sha256":"` + strings.Repeat("a", 64) + `","len":5}`
	rec := func(items string) string {
		return `{"type":"QUOTE","task":"task_01JAAAAAAAAAAAAAAAAAAAAAAA","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","agent":"ga","items":[` + items +
			`],"taskCounters":{"items":2,"deny":1},"traceCounters":{"items":2,"deny":1},"ts":1}`
	}
	good := `{"name":"gh.pr.comment","args":{"remote":"origin","number":7,"body":` + h + `},"cost":"ask_cli","reason":"signed","exact":true}`
	b.ok(rootdProducer, rec(good+`,{"name":"repo.push","args":{"remote":"origin"},"cost":"ask_cli","reason":"signed","exact":false}`))
	b.ok(rootdProducer, rec(`{"name":"repo.push","args":{},"cost":"deny","reason":"ADMISSION_REJECTED","exact":false,"batchAdmissionDeny":true}`))
	for _, c := range []struct{ rec, why string }{
		{rec(`{"name":"gh.pr.comment","args":{"remote":"origin","number":7,"body":"sk-live-body"},"cost":"run","exact":true}`), "/items/0/args/body: hash-class"},
		{rec(good + `,{"name":"secret.set","args":{"name":"k","value":"sk-live-val"},"cost":"deny","reason":"UNKNOWN_OP","exact":true}`), "/items/1/name: not an op an agent may call"},
		{rec(`{"name":"file.write","args":{"path":"/srv/a/x","content":` + h + `,"token":"sk-live-tok"},"cost":"run","exact":true}`), "/items/0/args/token: undeclared"},
		{rec(`{"name":"no.such.op","args":{},"cost":"run","exact":true}`), "/items/0/name: not an op an agent may call"},
		{rec(`{"args":{"value":"sk-live-noname"},"cost":"run","exact":true}`), "/items/0/name: not an op an agent may call"},
		{rec(`{"name":"repo.push","args":{},"cost":"run","exact":true,"note":"sk-live-note"}`), "/items/0/note: not a QUOTE item field"},
		{rec(good) + `x`, "unique keys"},
		{strings.Replace(rec(good), `"ts":1`, `"ts":1,"body":"sk-live-top"`, 1), "/body: not an QUOTE field"},
		{`{"type":"QUOTE","items":"sk-live-items"}`, "/items: not a list of objects"},
	} {
		if r := b.nack(rootdProducer, c.rec, CodeBadRecord); !strings.Contains(r.Detail, c.why) || strings.Contains(r.Detail, "sk-live") {
			t.Errorf("%s: detail %q, want %q and no value", c.rec, r.Detail, c.why)
		}
	}
	b.verify()
}

func TestSinkCheck(t *testing.T) {
	b := newBox(t)
	h := `{"sha256":"` + strings.Repeat("a", 64) + `","len":5}`
	big := strings.Repeat("x", 1025)
	for _, c := range []struct{ rec, why string }{
		{`{"type":"INTENT","opId":"s1","name":"secret.set","origin":"admin","args":{"name":"k","value":"sk-live-123"}}`, "/args/value: drop-class"},
		{`{"type":"INTENT","opId":"s2","name":"gh.pr.comment","args":{"remote":"r","number":1,"body":"hello"}}`, "/args/body: hash-class"},
		{`{"type":"INTENT","opId":"s3","name":"file.write","args":{"path":"/srv/a/x","content":{"sha256":"zz","len":5}}}`, "/args/content: hash-class"},
		{`{"type":"INTENT","opId":"s4","name":"file.write","args":{"path":"/srv/a/x","content":` + h + `,"token":"t"}}`, "/args/token: undeclared"},
		{`{"type":"INTENT","opId":"s5","name":"file.write","args":{"path":"` + big + `","content":` + h + `}}`, "/args/path: keep-class string over"},
		{`{"type":"INTENT","opId":"s6","name":"egress.allow","origin":"admin","args":{"svc":"keys","entry":"` + big + `"}}`, "/args/entry: keep-class"},
		{`{"type":"INTENT","opId":"s7","name":"ask.batch","args":{"shape":"push+pr","ops":[{"name":"gh.pr.create","args":{"remote":"r","head":"h","base":"main","title":"t","body":` + h + `}}]}}`, "/args/ops/0/args/title: hash-class"},
		// the stored bytes are the checked ones: no duplicate key, no case variant, no key outside the record's fields
		{`{"type":"INTENT","opId":"s8","name":"file.write","args":{"path":"/srv/a/x","content":"sk-live-dup","content":` + h + `}}`, "unique keys"},
		{`{"type":"INTENT","opId":"s9","name":"secret.set","origin":"admin","Args":{"name":"k","value":"sk-live-case"}}`, "/Args: not an INTENT field"},
		{`{"type":"INTENT","opId":"s10","name":"file.write","args":{"path":"/srv/a/x","content":` + h + `},"value":"sk-live-top"}`, "/value: not an INTENT field"},
		{`{"type":"INTENT","opId":"s11","name":"secret.sett","args":{"value":"sk-live-unreg"}}`, "/name: not a registry op"},
		{`{"type":"INTENT","opId":"s12","args":{"value":"sk-live-noname"}}`, "/name: not a registry op"},
		{`{"type":"TAINT","subject":"workspace:alice#1","source":"` + big + `"}`, "/source: keep-class string over"},
		{`{"type":"ALERT","Subject":"sk-live-alert"}`, `/Subject: a case variant of "subject"`},
		// #221: a member is {name, args} of an op its container may hold, with args an object; a key is a keep string too.
		// #357: an ask.batch holds any op an agent may call, its role CheckBatch's; never an admin op or a container
		{`{"type":"INTENT","opId":"s13","name":"ask.batch","args":{"shape":"push+pr","ops":[{"name":"agent.add","args":{"name":"a"}}]}}`, "/args/ops/0: not {name, args}"},
		{`{"type":"INTENT","opId":"s17","name":"ask.batch","args":{"shape":"push+pr","ops":[{"name":"ask.quote","args":{"ops":[]}}]}}`, "/args/ops/0: not {name, args}"},
		{`{"type":"INTENT","opId":"s18","name":"ask.batch","args":{"shape":"push+pr","ops":[{"name":"file.write","args":{"path":"/srv/a/x","content":"sk-live-member"}}]}}`, "/args/ops/0/args/content: hash-class"},
		{`{"type":"INTENT","opId":"s14","name":"ask.quote","args":{"ops":[{"name":"agent.add","args":{"name":"a"}}]}}`, "/args/ops/0: not {name, args}"},
		{`{"type":"INTENT","opId":"s15","name":"ask.quote","args":{"ops":[{"name":"secret.set","value":"sk-live-member"}]}}`, "/args/ops/0: not {name, args}"},
		{`{"type":"INTENT","opId":"s16","name":"os.pkg.install","args":{"packages":[{"` + big + `":1}]}}`, "/args/packages/0/~x: keep-class string over"},
	} {
		if r := b.nack(rootdProducer, c.rec, CodeBadRecord); !strings.Contains(r.Detail, c.why) || strings.Contains(r.Detail, "sk-live") {
			t.Errorf("%s: detail %q, want %q and no value", c.rec, r.Detail, c.why)
		}
	}
	b.nack(rootdProducer, `{"type":"RESULT","opId":"s1","status":"executed"}`, CodeUnknownOp)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"g1","name":"file.write","args":{"path":"/srv/a/x","content":`+h+`}}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"g2","name":"app.logs","args":{"app":"a"}}`)
	b.nack(rootdProducer, `{"type":"RESULT","opId":"g2","status":"executed","outputs":{"log":["line"]}}`, CodeBadRecord)
	b.nack(rootdProducer, `{"type":"RESULT","opId":"g2","status":"executed","outputs":{"log":["sk-live-out"]},"Outputs":{"log":`+h+`}}`, CodeBadRecord)
	b.nack(rootdProducer, `{"type":"RESULT","opId":"g2","status":"executed","outputs":{"log":["sk-live-out"]},"outputs":{"log":`+h+`}}`, CodeBadRecord)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"g3","name":"egress.allow","origin":"admin","args":{"svc":"keys","entry":"example.com"}}`)
	b.nack(rootdProducer, `{"type":"INTENT","opId":"g4","name":"egress.allow","origin":"admin","args":{"svc":"keys","entry":"e","value":"sk-live-edit"}}`, CodeBadRecord)
	b.ok(rootdProducer, `{"type":"RESULT","opId":"g2","status":"executed","outputs":{"log":`+h+`}}`)
	// keys' record of a model request (§6.3): ACKed like the other best-effort records, before keys forwards
	b.ok("keys", `{"type":"LLM","task":"task_01JAAAAAAAAAAAAAAAAAAAAAAA","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","vendor":"anthropic",`+
		`"endpoint":"/v1/messages","model":"claude-opus-5-5","reservedNanos":12,"server":[],"body":`+h+`}`)
	// one sent with a session's Claude login (#370): the record says so, and holds no part of the login
	b.ok("keys", `{"type":"LLM","task":"ses_01JAAAAAAAAAAAAAAAAAAAAAAA","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAB","vendor":"anthropic",`+
		`"endpoint":"/v1/messages","model":"claude-opus-5-5","reservedNanos":0,"login":true,"server":[],"body":`+h+`}`)
	for _, r := range b.verify() {
		data, _ := os.ReadFile(filepath.Join(b.dir, SegName(r.Seg)))
		if strings.Contains(string(data), "sk-live") || strings.Contains(string(data), `"hello"`) {
			t.Fatalf("%s holds a NACKed value", SegName(r.Seg))
		}
	}
}

// #95: name-keyed workspace rows from earlier releases move to the agent that holds the name now; a name with no agent
// keeps its row, and the move runs once.
func TestRekeyWorkspaces(t *testing.T) {
	db, err := openTaintDB(filepath.Join(t.TempDir(), "taint.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO taint(subject, tainted, epoch, source) VALUES('workspace:alice', 1, 3, 'x'), ('workspace:gone', 1, 1, 'x'),
			('workspace:bob#2', 0, 2, 'x'), ('task:T1', 1, 1, 'x')`,
		`INSERT INTO writers VALUES('task:T1', 'workspace:alice'), ('session:S1', 'workspace:gone')`,
		`INSERT INTO task_subjects VALUES('task:T1', 'workspace:alice')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	uid := func(name string) (int, error) {
		calls++
		if name == "alice" {
			return 70007, nil
		}
		return 0, errors.New("no such user")
	}
	dump := func() string {
		var out []string
		for _, q := range []string{"SELECT subject || ' ' || tainted || ' ' || epoch FROM taint", "SELECT holder || ' ' || workspace FROM writers",
			"SELECT task || ' ' || subject FROM task_subjects"} {
			rows, err := db.Query(q + " ORDER BY 1")
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var s string
				rows.Scan(&s)
				out = append(out, s)
			}
			rows.Close()
		}
		return strings.Join(out, "; ")
	}
	want := "task:T1 1 1; workspace:alice#7 1 3; workspace:bob#2 0 2; workspace:gone 1 1; session:S1 workspace:gone; task:T1 workspace:alice#7; task:T1 workspace:alice#7"
	for i := 0; i < 2; i++ {
		if err := rekeyWorkspaces(db, uid); err != nil {
			t.Fatal(err)
		}
		if got := dump(); got != want {
			t.Fatalf("run %d:\n got %s\nwant %s", i, got, want)
		}
	}
	if calls != 3 { // alice and gone, then gone again: rows already keyed by N are never looked up
		t.Fatalf("uid lookups: %d", calls)
	}
}

// #103's records as rootd sends them: a task-start snapshot of a tainted workspace (INTENT bound to its epoch, the
// taint copied to snap:<id>, RESULT), then the undo (SUBJECT_ADD, a pre-restore snapshot, the signed restore). The
// workspace, cleared in between, is tainted again by the restore: it keeps the taint the snapshot had.
func TestSnapshotUndoRecords(t *testing.T) {
	b := newBox(t)
	const ws, snap = "workspace:alice#1", "snap_01M835M8X3M3NJE9SMNZESK3EY"
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"`+ws+`"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"`+ws+`","source":"x"}`)
	b.nack(rootdProducer, `{"type":"INTENT","opId":"`+snap+`","name":"workspace.snapshot","origin":"rootd","agent":"alice","task":"task_T1","taintEpochs":{"`+ws+`":0}}`, CodeStale)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+snap+`","name":"workspace.snapshot","origin":"rootd","agent":"alice","task":"task_T1","taintEpochs":{"`+ws+`":1}}`)
	b.ok(rootdProducer, `{"type":"TAINT","subject":"snap:`+snap+`","source":"`+ws+`"}`)
	b.ok(rootdProducer, `{"type":"RESULT","opId":"`+snap+`","status":"executed","detail":""}`)
	b.ok(rootdProducer, `{"type":"WRITER_DEL","holder":"task:T1"}`)
	b.ok(rootdProducer, clearRec(clearID(1), ws, "S1", 1))
	b.ok(rootdProducer, result(clearID(1), "executed"))
	if r := b.taint(ws); r.Tainted {
		t.Fatal("not cleared")
	}
	b.ok(rootdProducer, `{"type":"SUBJECT_ADD","task":"task:T1","subject":"`+ws+`"}`)
	if rep := b.ok(rootdProducer, `{"type":"taint.get","holder":"task:T1"}`); !slices.ContainsFunc(rep.View.Subjects, func(r taintRow) bool { return r.Subject == ws && r.Epoch == 2 }) {
		t.Fatalf("the ended task's view lacks the workspace: %+v", rep.View)
	}
	b.ok(rootdProducer, restoreRec("pnd_01JF0000000000000000000R06", ws, snap))
	b.ok(rootdProducer, `{"type":"RESULT","opId":"pnd_01JF0000000000000000000R06","status":"executed","detail":""}`)
	if r := b.taint(ws); !r.Tainted || r.Epoch != 3 {
		t.Fatalf("restored workspace: want the snapshot's taint at a new epoch, got %+v", r)
	}
	b.verify()
}

// fill sends records from p until segment n is the newest.
func (b *box) fill(p, rec string, n uint64) {
	b.t.Helper()
	for i := 0; b.newest() < n; i++ {
		if i > 200 {
			b.t.Fatalf("no rotation into %s: the newest is %s", SegName(n), SegName(b.newest()))
		}
		b.ok(p, rec)
	}
}

// reasons is the reason of each record of type typ (alert, violation) in the chain, in chain order.
func (b *box) reasons(typ string) []string {
	b.t.Helper()
	ns, err := Segments(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, n := range ns {
		data, err := os.ReadFile(filepath.Join(b.dir, SegName(n)))
		if err != nil {
			b.t.Fatal(err)
		}
		for _, l := range strings.Split(string(data), "\n") {
			var r Record
			var a struct{ Reason string }
			if json.Unmarshal([]byte(l), &r) == nil && r.Type == typ && json.Unmarshal(r.Body, &a) == nil {
				out = append(out, a.Reason)
			}
		}
	}
	return out
}

// #211 R84: segment numbers outgrow six digits. seg-1000000.jsonl follows seg-999999.jsonl, and a name SegName does not
// give (more zeros, fewer digits, a number past uint64) is no segment, so it cannot alias one.
func TestSegmentsPastSixDigits(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"seg-999999.jsonl", "seg-1000000.jsonl", "seg-0000001.jsonl", "seg-00001.jsonl", "seg-99999999999999999999.jsonl"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if ns, err := Segments(dir); err != nil || !slices.Equal(ns, []uint64{999999, 1000000}) {
		t.Fatalf("Segments: %v %v, want [999999 1000000]", ns, err)
	}
	// a chain numbered up to seg-999999 rotates into seg-1000000, and a restart goes on in it
	b := newBox(t)
	rec := `{"type":"TAINT","subject":"task:T1","source":"s"}`
	b.fill("proxy", rec, 2)
	b.s.Close()
	for i, n := range []uint64{999998, 999999} {
		p := filepath.Join(b.dir, SegName(uint64(i+1)))
		unlock(t, p) // +i and +a forbid the rename
		if err := os.Rename(p, filepath.Join(b.dir, SegName(n))); err != nil {
			t.Fatal(err)
		}
	}
	b.start()
	b.fill("proxy", rec, 1000000)
	seq := b.ok("proxy", rec).Seq
	b.start()
	if r := b.ok("proxy", rec); r.Seq != seq+1 {
		t.Fatalf("after the restart: seq %d, want %d", r.Seq, seq+1)
	}
	// verify reads a chain from seg-000001 only (#133): the newest follows the close before it, as auditd's start reads it
	data, _ := os.ReadFile(filepath.Join(b.dir, SegName(1000000)))
	prev, _ := os.ReadFile(filepath.Join(b.dir, SegName(999999)))
	sc, err := ScanSegment(data, "", 0, false)
	if err == nil {
		_, err = follows(prev, data, sc)
	}
	if b.newest() != 1000000 || err != nil || sc.Closed {
		t.Fatalf("want the chain to end in an open %s after %s: %v, %+v", SegName(1000000), SegName(999999), err, sc)
	}
}

// #211 R86: rootd stopped after it renamed seg-000001 into place, before +a, or its +a failed. A start that finds seg 1
// with no record asks for audit.create again (it is idempotent, and sets the +a) before it writes the open.
func TestEmptyFirstSegmentCreatedAgain(t *testing.T) {
	b := newBox(t)
	b.dir = tempDir(t)
	down, calls := true, 0
	b.sealer = func(s Sealer) Sealer { return rootdDown{s, &down, &calls} }
	b.up() // a box's first start: it makes taint.db, and seg 1 waits for rootd
	b.s.Close()
	p := filepath.Join(b.dir, SegName(1))
	if err := os.WriteFile(p, nil, 0o640); err != nil { // what createSeg leaves when it stops after the rename
		t.Fatal(err)
	}
	down, calls = false, 0
	b.start()
	if calls != 1 {
		t.Fatalf("rootd calls in a start on an empty seg 1: %d, want 1 (audit.create)", calls)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	fl, err := GetFlags(f)
	f.Close()
	if runtime.GOOS == "linux" && (err != nil || fl&flagAppend == 0) {
		t.Fatalf("seg 1 takes records without +a: flags %#x (%v)", fl, err)
	}
	b.verify()
}

// The ledger is the file that its path names, also by a relative path and with characters that end a name in a file: URI.
func TestTaintDBPath(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, dir := range []string{"audit", "a#b?c%41 d"} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "taint.db")
		db, err := openTaintDB(path, false)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		defer db.Close()
		rdb, err := openTaintReader(path)
		if err != nil {
			t.Fatalf("%s: the read pool: %v", path, err)
		}
		defer rdb.Close()
		var n int
		if err := rdb.QueryRow("SELECT count(*) FROM taint").Scan(&n); err != nil {
			t.Errorf("%s: the read pool: %v", path, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the ledger is another file: %v", err)
		}
	}
}

// #211 R87: taint.db holds the taint the chain records. auditd does not start when taint.db is missing or empty beside
// a chain, which would clear every taint; restored with its chain, it starts and the taint is still there.
func TestTaintDBMissingBesideChain(t *testing.T) {
	for _, tc := range []struct {
		name string
		lose func(db string) error
	}{
		{"missing", os.Remove},
		{"zero bytes", func(db string) error { return os.Truncate(db, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			b.ok("proxy", `{"type":"TAINT","subject":"workspace:alice#1","source":"x"}`)
			b.s.Close() // the last connection's close checkpoints the WAL into taint.db
			db := filepath.Join(b.dir, "taint.db")
			saved, err := os.ReadFile(db)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range []string{"-wal", "-shm"} {
				if err := os.Remove(db + x); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
			if err := tc.lose(db); err != nil {
				t.Fatal(err)
			}
			s := b.server()
			err = s.Start()
			s.Close()
			if err == nil || !strings.Contains(err.Error(), "restore taint.db together with its chain") {
				t.Fatalf("Start with taint.db %s beside a chain: %v, want a refusal", tc.name, err)
			}
			if err := os.WriteFile(db, saved, 0o600); err != nil {
				t.Fatal(err)
			}
			b.start()
			if r := b.taint("workspace:alice#1"); !r.Tainted || r.Epoch != 1 {
				t.Fatalf("after the restore: %+v, want tainted at epoch 1", r)
			}
		})
	}
}

// #211 R88: an alert raised while the chain can take no record waits for it, then goes in ahead of the next record:
// disk-full mode found at start, and disk_ok while a new boot's seal waits for rootd.
func TestAlertsWaitForTheChain(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	b.avail = 1000 // below the reserve when auditd starts again
	b.start()
	if got := b.reasons(TypeAlert); !slices.Equal(got, []string{"disk_full"}) {
		t.Fatalf("alerts after a start in disk-full mode: %q, want [disk_full]", got)
	}
	b.ok(rootdProducer, `{"type":"INTENT","opId":"op-r","name":"agent.remove","origin":"admin","signer":"boxadmin:ssh","args":{"name":"bob"}}`)
	b.bootID = "boot-2"
	down, calls := true, 0
	b.sealer = func(s Sealer) Sealer { return rootdDown{s, &down, &calls} }
	b.up() // a new boot: the start writes close, and the seal waits for rootd
	b.avail = 10 << 30
	b.nack("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`, CodeUnavailable)
	down = false
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	if got := b.reasons(TypeAlert); !slices.Equal(got, []string{"disk_full", "disk_full", "disk_ok"}) {
		t.Fatalf("alerts: %q, want [disk_full disk_full disk_ok]", got)
	}
	b.verify()
}

// #211 R89: the newest segment must follow the close of the one before it, as verify reads them. auditd does not start
// on another chain's segment in its place, sealed or open, and rootd does not seal one.
func TestNewestFollowsTheClose(t *testing.T) {
	other := newBox(t) // another box: its chain is consistent on its own
	other.fill("proxy", `{"type":"TAINT","subject":"task:O1","source":"o"}`, 2)
	other.s.Close()
	for _, n := range []uint64{1, 2} { // the other chain's sealed seg 1, and its open seg 2
		foreign, err := os.ReadFile(filepath.Join(other.dir, SegName(n)))
		if err != nil {
			t.Fatal(err)
		}
		b := newBox(t)
		b.fill("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`, 2)
		b.s.Close()
		p := filepath.Join(b.dir, SegName(2))
		unlock(t, p)
		if err := os.WriteFile(p, foreign, 0o640); err != nil {
			t.Fatal(err)
		}
		s := b.server()
		err = s.Start()
		s.Close()
		if err == nil {
			t.Fatalf("auditd started with the other chain's %s as its newest segment", SegName(n))
		}
		t.Logf("other chain's %s: %v", SegName(n), err)
		if n != 1 {
			continue
		}
		sc, err := ScanSegment(foreign, "", 0, false)
		if err != nil || !sc.Closed {
			t.Fatalf("%v %+v", err, sc)
		}
		if err := (&Files{Dir: b.dir, UID: os.Getuid(), GID: os.Getgid()}).Seal(2, sc.LastHash); err == nil {
			t.Fatal("rootd sealed a segment that does not follow the close before it")
		}
		if _, err := os.Stat(filepath.Join(b.dir, SegName(3))); err == nil {
			t.Fatal("the refused seal created the next segment")
		}
	}
}

// #211 R91: a best-effort record type comes only from the producers §9 names: WITNESS, GATE_MISMATCH, PAUSE_PID_STALE,
// QUOTE and PASSKEY (#353) from rootd, PAD_OVERRUN from rootd and agentboxd, BUS_STRIP from agentboxd (#949), ALERT from
// rootd and keys (a milestone 7 reason from rootd alone, TestAlertReasons), cache records and an app's CONNECT (#736)
// from the proxy, LLM from keys, and DENY and DENY_FLOOD by any enforcer but floor (TestRootdOnlyRecords) from all five.
// Any other sender is refused NOT_ALLOWED, with a journal line.
func TestBestEffortProducers(t *testing.T) {
	b := newBox(t)
	var logged []string
	b.s.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	all := []string{rootdProducer, "agentboxd", "proxy", "keys", "git"}
	const deny = `{"type":"DENY","id":"dn_01JF0000000000000000000000","code":"UNKNOWN_OP","by":"gate","count":1,"first":1,"last":1}`
	for rec, from := range map[string][]string{
		`{"type":"WITNESS","task":"task:T1","lines":1,"dropped":0}`:                                             {rootdProducer},
		`{"type":"GATE_MISMATCH","task":"task:T1","kinds":["forged"]}`:                                          {rootdProducer},
		`{"type":"PAD_OVERRUN","op":"ask.quote","code":"BUSY","ms":3}`:                                          {rootdProducer, "agentboxd"},
		`{"type":"BUS_STRIP","task":"task_01JF0000000000000000000001","op":"bus.task.send","count":2}`:          {"agentboxd"},
		`{"type":"PAUSE_PID_STALE","agent":"alice","reason":"wrong_userns"}`:                                    {rootdProducer},
		`{"type":"QUOTE","task":"task:T1","agent":"alice","items":[]}`:                                          {rootdProducer},
		`{"type":"ALERT","reason":"reflect","task":"task:T1"}`:                                                  {rootdProducer, "keys"},
		`{"type":"CACHE","event":"fill","agent":"alice","bytes":3}`:                                             {"proxy"},
		`{"type":"LLM","task":"task:T1","agent":"alice","vendor":"x"}`:                                          {"keys"},
		`{"type":"PASSKEY","event":"probation","regId":"reg_01JF0000000000000000000000","approver":"boxadmin"}`: {rootdProducer},
		`{"type":"CONNECT","app":1,"owner":"alice#1","host":"x.example","port":443,"class":"untrusted"}`:        {"proxy"}, // #736
		deny: all, `{"type":"DENY_FLOOD","by":"gate","count":7}`: all,
	} {
		for _, p := range all {
			if slices.Contains(from, p) {
				b.ok(p, rec)
				continue
			}
			n := len(logged)
			r := b.nack(p, rec, CodeNotAllowed)
			if len(logged) == n {
				t.Errorf("%s from %s: refused with no journal line", rec, p)
			}
			if want := " comes only from " + strings.Join(from, " and "); !strings.HasSuffix(r.Detail, want) {
				t.Errorf("%s from %s: refused with %q, want one that ends in %q", rec, p, r.Detail, want)
			}
		}
	}
	b.verify()
}

// #355: the witness records and the floor's denials come from rootd's socket only (§5.6 Integrity, §9): WITNESS,
// GATE_MISMATCH, and a DENY or DENY_FLOOD by floor. From agentboxd, the proxy, keys or git each is NOT_ALLOWED with a
// journal line, and none of them reaches the log; the same DENY by another enforcer is each producer's to send.
func TestRootdOnlyRecords(t *testing.T) {
	b := newBox(t)
	var logged []string
	b.s.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	const id = "dn_01JF0000000000000000000000"
	recs := []string{
		`{"type":"WITNESS","task":"task_01JF0000000000000000000001","lines":["` + id + ` repo.push ASK_DENIED floor"],"bad":0,"dropped":0,"end":"","incomplete":false}`,
		`{"type":"GATE_MISMATCH","task":"task_01JF0000000000000000000001","kinds":["forged"],"count":1}`,
		`{"type":"DENY","id":"` + id + `","code":"ASK_DENIED","by":"floor","task":"task_01JF0000000000000000000001","op":"repo.push","count":1,"first":1,"last":1}`,
		`{"type":"DENY","id":"` + id + `","code":"NOT_FOUND_OR_NOT_OWNED","by":"floor","count":1,"first":1,"last":1}`,
		`{"type":"DENY_FLOOD","task":"task_01JF0000000000000000000001","by":"floor","count":501}`,
	}
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		for _, rec := range recs {
			n := len(logged)
			b.nack(p, rec, CodeNotAllowed)
			if len(logged) == n || !strings.Contains(logged[len(logged)-1], p+".sock refused") {
				t.Errorf("%s from %s: refused with no journal line", rec, p)
			}
		}
	}
	for _, typ := range []string{"WITNESS", "GATE_MISMATCH", "DENY", "DENY_FLOOD"} {
		if n := len(b.reasons(typ)); n != 0 {
			t.Errorf("%d %s records from a producer that is not rootd", n, typ)
		}
	}
	for _, rec := range recs {
		b.ok(rootdProducer, rec)
	}
	// NOT_FOUND_OR_NOT_OWNED is cedar's and git's too: those records stay each producer's
	b.ok("agentboxd", `{"type":"DENY","id":"`+id+`","code":"NOT_FOUND_OR_NOT_OWNED","by":"cedar","count":1,"first":1,"last":1}`)
	b.ok("git", `{"type":"DENY","id":"`+id+`","code":"NOT_FOUND_OR_NOT_OWNED","by":"git","count":1,"first":1,"last":1}`)
	b.ok("agentboxd", `{"type":"DENY_FLOOD","by":"cedar","count":501}`)
	if w, g, d, f := len(b.reasons("WITNESS")), len(b.reasons("GATE_MISMATCH")), len(b.reasons("DENY")), len(b.reasons("DENY_FLOOD")); w != 1 || g != 1 || d != 4 || f != 2 {
		t.Errorf("records: %d WITNESS, %d GATE_MISMATCH, %d DENY, %d DENY_FLOOD", w, g, d, f)
	}
	b.verify()
}

// #575: an INTENT has the id of an op, of its pending row or of its snapshot, and of nothing else.
func TestIntentID(t *testing.T) {
	b := newBox(t)
	for _, kind := range ids.Kinds {
		rec := `{"type":"INTENT","opId":"` + ids.New(kind) + `","name":"agent.remove","origin":"admin","args":{"name":"bob"}}`
		if kind == ids.Op || kind == ids.Pending || kind == ids.Snap {
			b.ok(rootdProducer, rec)
		} else {
			b.nack(rootdProducer, rec, CodeBadRecord)
		}
	}
	b.verify()
}

// #211 R205: an INTENT comes from the producer that logs its op: agentboxd for an op it alone executes, rootd for every
// other (admin ops, ops that reach rootd, its own edits); the proxy, keys and git log none, and only rootd sends an
// origin. Each other sender is logged as a violation. A RESULT comes from its INTENT's producer.
func TestOpProducers(t *testing.T) {
	b := newBox(t)
	v0 := len(b.reasons(TypeViolation))
	const rm = `{"type":"INTENT","opId":"op-x","name":"agent.remove","origin":"admin","signer":"boxadmin:ssh","args":{"name":"bob"}}`
	const ack = `{"type":"INTENT","opId":"op-a","name":"bus.inbox.ack","args":{"messageId":"m1"}}`
	n := 0
	for _, p := range []string{"agentboxd", "proxy", "keys", "git", rootdProducer} {
		recs := []string{rm, `{"type":"RESULT","opId":"op-x","name":"agent.remove","status":"executed"}`,
			`{"type":"INTENT","opId":"op-x","name":"app.start"}`,                                                // reaches rootd
			`{"type":"INTENT","opId":"op-x","name":"egress.allow","args":{"svc":"keys","entry":"example.com"}}`, // rootd's own edit
			`{"type":"INTENT","opId":"op-x","name":"no.such.op"}`,
			`{"type":"TAINT","subject":"task:T1","source":"x","origin":"admin"}`,
			`{"type":"TAINT","subject":"task:T1","source":"x","signer":"boxadmin:ssh"}`} // who approved: rootd's to say (#949)
		switch p {
		case "agentboxd":
			recs = append(recs, strings.Replace(ack, `"args"`, `"origin":"gate","args"`, 1)) // its own op, with an origin
		case rootdProducer:
			recs = []string{ack} // agentboxd's op
		default:
			recs = append(recs, ack)
		}
		for _, rec := range recs {
			b.nack(p, rec, CodeViolation)
			n++
		}
	}
	b.ok("agentboxd", ack)
	b.nack(rootdProducer, `{"type":"RESULT","opId":"op-a","status":"executed"}`, CodeUnknownOp) // agentboxd's op
	b.ok("agentboxd", `{"type":"RESULT","opId":"op-a","status":"executed"}`)
	b.ok(rootdProducer, rm)
	b.nack("proxy", `{"type":"RESULT","opId":"op-x","status":"executed"}`, CodeUnknownOp) // rootd's op
	b.ok(rootdProducer, `{"type":"RESULT","opId":"op-x","status":"executed"}`)
	if got := len(b.reasons(TypeViolation)) - v0; got != n {
		t.Fatalf("%d violation records for %d violations", got, n)
	}
	for _, r := range b.reasons(TypeViolation) {
		if strings.Contains(r, "no.such.op") {
			t.Fatalf("a violation logs an op name the registry lacks: %q", r)
		}
	}
	b.verify()
}

// #211 R206: a RESULT's status is executed, failed or indeterminate and its errorCode a §5.6 code, so op.get never
// hands rootd's reconcile a status it doesn't know.
func TestResultStatusAndCode(t *testing.T) {
	b := newBox(t)
	for i, ok := range []string{`"status":"executed"`, `"status":"failed","errorCode":"EFFECT_FAILED"`, `"status":"indeterminate","errorCode":"INDETERMINATE"`} {
		op := fmt.Sprint("op-", i)
		b.ok(rootdProducer, `{"type":"INTENT","opId":"`+op+`","name":"app.start"}`)
		for _, bad := range []string{`"status":"bogus"`, `"status":"Executed"`, `"status":""`, `"status":"failed","errorCode":"NOT_A_CODE"`,
			`"status":"failed","errorCode":"effect_failed"`} {
			if r := b.nack(rootdProducer, `{"type":"RESULT","opId":"`+op+`",`+bad+`}`, CodeBadRecord); strings.Contains(r.Detail, "bogus") || strings.Contains(r.Detail, "NOT_A") {
				t.Errorf("%s: the detail echoes the value: %q", bad, r.Detail)
			}
		}
		b.ok(rootdProducer, `{"type":"RESULT","opId":"`+op+`",`+ok+`}`)
		st, _, _ := strings.Cut(strings.TrimPrefix(ok, `"status":"`), `"`)
		if rep := b.ok(rootdProducer, `{"type":"op.get","opId":"`+op+`"}`); rep.Op == nil || rep.Op.Status != st {
			t.Fatalf("op.get %s: %+v, want status %s", op, rep.Op, st)
		}
	}
}

// #595: a peer that closes with auditd's reply unread makes auditd's next read fail with ECONNRESET, which ReadMsgUnix
// returns as -1 bytes. fdFree passes 0 on, so the bufio.Reader over it ends that connection instead of panicking, and
// auditd goes on serving the others.
func TestPeerGoneReplyUnread(t *testing.T) {
	s := fakeServer(t, t.TempDir(), 1<<20)
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go s.Serve(l, Producer{"proxy", uint32(os.Getuid())})
	rec := []byte(`{"type":"TAINT","subject":"task:T1","source":"x"}` + "\n")
	for range 3 {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(rec)
		time.Sleep(100 * time.Millisecond) // the ACK is written, and never read
		c.Close()
	}
	time.Sleep(100 * time.Millisecond) // auditd's reads meet ECONNRESET
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(rec)
	var rep Reply
	if err := json.NewDecoder(c).Decode(&rep); err != nil || !rep.OK {
		t.Fatalf("a peer after the ones that left: %+v %v, want an ACK", rep, err)
	}
}

// #211 R85: a producer socket refuses descriptor passing (§2.1). A valid record sent with SCM_RIGHTS gets no reply and
// its connection closes, and auditd closes the descriptor the kernel put in its process; the same record with no
// descriptor is ACKed. fakeServer needs no chattr, so the unprivileged run covers it too.
func TestFDPassingRefused(t *testing.T) {
	s := fakeServer(t, t.TempDir(), 1<<20)
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go s.Serve(l, Producer{"proxy", uint32(os.Getuid())})
	f, err := os.CreateTemp(t.TempDir(), "passed")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rec := []byte(`{"type":"TAINT","subject":"task:T1","source":"x"}` + "\n")
	dial := func() *net.UnixConn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c.(*net.UnixConn)
	}
	c := dial()
	if _, _, err := c.WriteMsgUnix(rec, unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || len(b) > 0 {
		t.Fatalf("a record with a descriptor: reply %q (%v), want none, then EOF", b, err)
	}
	if n := openOn(t, f); n != 1 {
		t.Fatalf("%d descriptors open on the passed file, want only the test's own", n)
	}
	c = dial()
	c.Write(rec)
	var rep Reply
	if err := json.NewDecoder(c).Decode(&rep); err != nil || !rep.OK {
		t.Fatalf("the same record with no descriptor: %+v %v, want an ACK", rep, err)
	}
}

// openOn counts this process's descriptors open on f's file, from /dev/fd (Linux and darwin).
func openOn(t *testing.T, f *os.File) int {
	t.Helper()
	var want unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &want); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	fds, err := d.Readdirnames(-1) // names only: a stat through /dev/fd fails on some descriptors (darwin's kqueue)
	d.Close()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, name := range fds {
		var st unix.Stat_t
		if fd, err := strconv.Atoi(name); err == nil && unix.Fstat(fd, &st) == nil && st.Dev == want.Dev && st.Ino == want.Ino {
			n++
		}
	}
	return n
}

// #288, §5.3 read taint rule: the INTENT of a task's taintsOutput read taints the task, and the workspace it writes, in
// the INTENT's own transaction, so its ACK is the taint commit. A gate INTENT of one names its task; a human's (origin
// admin) has no task and taints nothing; a write's INTENT taints nothing.
func TestReadIntentTaints(t *testing.T) {
	b := newBox(t)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:alice#1"}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"r1","name":"gh.issue.read","origin":"gate","agent":"alice","task":"T1","args":{"remote":"origin","number":7}}`)
	var source string
	b.s.db.QueryRow("SELECT source FROM taint WHERE subject='task:T1'").Scan(&source)
	if !b.taint("task:T1").Tainted || source != "read:gh.issue.read" || !b.taint("workspace:alice#1").Tainted {
		t.Fatalf("the read's INTENT is ACKed, and the task (source %q) or its workspace is clean", source)
	}
	if r := b.nack(rootdProducer, `{"type":"INTENT","opId":"r2","name":"gh.pr.read","origin":"gate","args":{"remote":"origin","number":7}}`, CodeBadRecord); !strings.Contains(r.Detail, "names its task") {
		t.Fatalf("a gate read with no task: %+v", r)
	}
	b.ok(rootdProducer, `{"type":"INTENT","opId":"r3","name":"app.logs","origin":"admin","args":{"app":"a"}}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"r4","name":"repo.create","origin":"gate","agent":"alice","task":"T2","args":{"name":"app"}}`)
	if b.taint("task:T2").Tainted {
		t.Fatal("a write's INTENT tainted its task")
	}
}
