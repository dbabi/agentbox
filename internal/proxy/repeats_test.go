package proxy

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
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

// #892: a task and an app each connect to one host 1,000 times in a minute. A real auditd's chain then has two TAINT
// records for the task and two CONNECT records for the app, and the counts of each pair are all 1,000. Each request still
// waits for auditd: with it stopped, the next one of each gets 503 AUDIT_UNAVAILABLE.
func TestRepeatedConnects(t *testing.T) {
	r := newRig(t, map[string]string{"ga.list": "up.example.com:443\n", "app-7.list": "up.example.com:443\n"})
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
	head := connect("up.example.com:443")
	for range n {
		now.Add(50)
		task, _, tc := r.do(t, "ga", head)
		app, _, ac := r.app(t, 7, head)
		tc.Close()
		ac.Close()
		if task.StatusCode != 200 || app.StatusCode != 200 {
			t.Fatalf("CONNECT: the task got %s, the app %s", task.Status, app.Status)
		}
	}
	now.Add(60_000)
	a.EndRepeats()
	counts := map[string][]float64{} // of each record without its count
	_, err = audit.WalkDir(dir, func(_ uint64, rec audit.Record, _ string) {
		if rec.Type != "TAINT" && rec.Type != "CONNECT" {
			return
		}
		var b map[string]any
		json.Unmarshal(rec.Body, &b)
		c, _ := b["count"].(float64)
		delete(b, "count")
		k, _ := json.Marshal(b)
		counts[string(k)] = append(counts[string(k)], c)
	})
	want := map[string][]float64{
		`{"source":"proxy:up.example.com:443","subject":"task:` + tid + `"}`:              {0, n - 1},
		`{"app":7,"class":"untrusted","host":"up.example.com","owner":"ga#1","port":443}`: {0, n - 1},
	}
	if err != nil || !reflect.DeepEqual(counts, want) {
		t.Fatalf("%d CONNECTs each left the records %v (%v), want %v: no count in the first, the rest in one more", n, counts, err, want)
	}

	l.Close()
	resp, _, _ := r.do(t, "ga", head)
	denied(t, resp, 503, "AUDIT_UNAVAILABLE")
	resp, _, _ = r.app(t, 7, head)
	denied(t, resp, 503, "AUDIT_UNAVAILABLE")
}
