package audit

import (
	"bufio"
	"errors"
	"net"
	"path/filepath"
	"testing"
)

// Send returns nil only on an ACK: a NACK, a closed connection and a missing socket are errors, and each tells the caller
// whether auditd may have the record (#292).
func TestSend(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	replies := make(chan string, 3)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadBytes('\n')
			if r := <-replies; r != "" {
				c.Write([]byte(r + "\n"))
			}
			c.Close()
		}
	}()
	rec := map[string]any{"type": "TAINT", "subject": "task:t", "source": "cache:go"}
	replies <- `{"ok":true,"seq":7}`
	if err := Send(sock, rec); err != nil {
		t.Errorf("ACK: %v", err)
	}
	var nack *NACK
	replies <- `{"ok":false,"code":"STALE"}`
	if err := Send(sock, rec); !errors.As(err, &nack) || nack.Code != CodeStale {
		t.Errorf("NACK: %v", err)
	}
	replies <- ""
	if err := Send(sock, rec); err == nil || errors.As(err, &nack) || errors.Is(err, ErrNotSent) {
		t.Errorf("no reply, so auditd may have the record: %v", err)
	}
	if err := Send(filepath.Join(t.TempDir(), "none.sock"), rec); !errors.Is(err, ErrNotSent) {
		t.Errorf("no socket: %v", err)
	}
	if err := Send(sock, map[string]any{"type": func() {}}); !errors.Is(err, ErrNotSent) {
		t.Errorf("a record that is no JSON: %v", err)
	}
}
