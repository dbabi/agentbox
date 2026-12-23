package proxy

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/audit"
)

// plainSeal is rootd's half of a segment, without chattr.
type plainSeal string

func (d plainSeal) Create(seg uint64) error {
	return os.WriteFile(filepath.Join(string(d), audit.SegName(seg)), nil, 0o640)
}
func (d plainSeal) Seal(seg uint64, _ string) error { return d.Create(seg + 1) }

// #892: a task's 1,000 CONNECTs to one host in a minute leave two TAINT records in a real auditd's chain, whose counts
// are all 1,000. Each CONNECT still waits for auditd: with it stopped, the next one gets 503 AUDIT_UNAVAILABLE.
func TestRepeatedConnects(t *testing.T) {
	r := newRig(t, map[string]string{"ga.list": "up.example.com:443\n"})
	up, _ := upstream(t)
	r.dial.set(up)
	dir, sock := t.TempDir(), filepath.Join(t.TempDir(), "p.sock")
	var now atomic.Int64 // auditd's clocks, in ms
	now.Store(time.Now().UnixMilli())
	a := &audit.Server{Dir: dir, Seal: plainSeal(dir), ReserveBytes: 1 << 20, Wall: now.Load, Boot: now.Load, Logf: t.Logf}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go a.Serve(l, audit.Producer{Name: "proxy", UID: uint32(os.Getuid())})
	r.auditd = func(rec map[string]any) error { return audit.Send(sock, rec) }

	const n = 1000
	for range n {
		now.Add(50)
		resp, _, c := r.do(t, "ga", connect("up.example.com:443"))
		if c.Close(); resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %s", resp.Status)
		}
	}
	now.Add(60_000)
	a.EndRepeats()
	var counts []int64
	if _, err := audit.WalkDir(dir, func(_ uint64, rec audit.Record, _ string) {
		var b struct {
			Subject, Source string
			Count           int64
		}
		if rec.Type == "TAINT" && json.Unmarshal(rec.Body, &b) == nil && b.Subject == "task:"+tid && b.Source == "proxy:up.example.com:443" {
			counts = append(counts, b.Count)
		}
	}); err != nil || !slices.Equal(counts, []int64{0, n - 1}) {
		t.Fatalf("%d CONNECTs left TAINT records with the counts %v (%v), want none in the first and %d in one more", n, counts, err, n-1)
	}

	l.Close()
	resp, _, _ := r.do(t, "ga", connect("up.example.com:443"))
	denied(t, resp, 503, "AUDIT_UNAVAILABLE")
}
