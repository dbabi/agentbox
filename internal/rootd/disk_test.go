package rootd

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// #878: a record that auditd says the disk was slow for alerts once a boot, as a record and on ntfy, and no other does. Its
// sender doesn't wait for the alert. An alert that rootd couldn't queue comes with the next such record.
func TestSlowDisk(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rd") // short: a socket path holds 104 bytes on macOS
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	must(t, err)
	t.Cleanup(func() { l.Close() })
	slow := make(chan int64, 2)
	for _, reply := range []string{`{"ok":true,"seq":1}`, `{"ok":true,"seq":2,"slowMs":3100}`} {
		go func() {
			if c, err := l.Accept(); err == nil {
				bufio.NewReader(c).ReadString('\n')
				io.WriteString(c, reply+"\n")
				c.Close()
			}
		}()
		sent := make(chan struct{})
		must(t, auditSend(l.Addr().String(), map[string]any{"type": "TAINT"}, func(ms int64) { <-sent; slow <- ms }))
		close(sent)
	}
	if ms := <-slow; ms != 3100 || len(slow) > 0 {
		t.Fatalf("a slow record of 3100 ms came as %d, and %d more", ms, len(slow))
	}
	r := newKernelRig(t)
	ddl := func(q string) {
		_, err := r.s.db.Exec(q)
		must(t, err)
	}
	for i, boot := range []string{"boot-1", "boot-1", "boot-2"} {
		r.s.tasks.boot = boot
		r.s.slowTold.Store(false) // a new rootd
		ddl(`CREATE TRIGGER full BEFORE INSERT ON audit_outbox BEGIN SELECT RAISE(ABORT, 'full'); END`)
		r.s.slowDisk(3100)
		ddl(`DROP TRIGGER full`)
		r.s.slowDisk(3100)
		r.s.slowDisk(3100)
		n, want := 0, 1+i/2
		for _, a := range r.records("ALERT", 0) {
			if b, _ := json.Marshal(a); string(b) == `{"ms":3100,"reason":"slow_disk"}` {
				n++
			}
		}
		if ntfy := r.n(t, `SELECT count(*) FROM alert_outbox WHERE title='agentbox: slow disk' AND instr(msg, '3.1 s')`); n != want || ntfy != want {
			t.Errorf("slow record %d: %d ALERT records and %d ntfy alerts, want %d of each", i+1, n, ntfy, want)
		}
	}
}
