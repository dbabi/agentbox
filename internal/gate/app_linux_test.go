package gate

import (
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #750: an app's socket is served as a task's is. Conn gets each connection of the app's own uid with the app and its
// owner; one past Conns gets Busy's answer; a peer of another uid is closed with no reply, before either; and one that
// passes a descriptor is closed. A revoke closes every connection the socket accepted, the one Busy still answers among
// them.
func TestAppSocket(t *testing.T) {
	who, held := make(chan string, 8), make(chan struct{}, 8)
	s, _ := appServer(t, func(s *Server) {
		s.Conns = 2
		s.Apps.IDs = func(m int) (uint32, uint32) {
			if m == 8 {
				return uint32(os.Getuid()) + 1, uint32(os.Getgid())
			}
			return uint32(os.Getuid()), uint32(os.Getgid())
		}
		s.Apps.Conn = func(m int, owner string, c net.Conn) {
			who <- fmt.Sprint(m, " ", owner)
			io.Copy(c, c) // echo until the connection ends
		}
		s.Apps.Busy = func(m int, c net.Conn, limit int64) {
			fmt.Fprintf(c, "busy %d %d\n", m, limit)
			held <- struct{}{}
			io.Copy(io.Discard, c) // still answering when the revoke comes
		}
	})
	p, other := appDir(t, s, 7), appDir(t, s, 8)
	if rep := s.Control([]byte(appRegister(7, "ga#1"))); rep["ok"] != true {
		t.Fatal(rep)
	}
	if rep := s.Control([]byte(fmt.Sprintf(`{"call":"app.register","app":8,"uid":%d,"owner":"ga#1"}`, os.Getuid()+1))); rep["ok"] != true {
		t.Fatal(rep)
	}
	end := func(c net.Conn) { // c gives nothing more but its end
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if b, err := io.ReadAll(c); len(b) != 0 || os.IsTimeout(err) {
			t.Fatalf("the connection gave %q, %v, want its close alone", b, err)
		}
	}
	end(dial(t, other)) // this test is not app 8's uid
	var cs []net.Conn
	for range 2 {
		c := dial(t, p)
		c.Write([]byte("ping"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
			t.Fatalf("echo: %q %v", b, err)
		}
		if w := <-who; w != "7 ga#1" {
			t.Fatalf("Conn got %q, want app 7 and its owner", w)
		}
		cs = append(cs, c)
	}
	busy := dial(t, p)
	busy.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, len("busy 7 2\n"))
	if _, err := io.ReadFull(busy, b); err != nil || string(b) != "busy 7 2\n" {
		t.Fatalf("a connection past Conns: %q %v", b, err)
	}
	<-held
	if len(who) != 0 {
		t.Fatalf("Conn got %q too", <-who)
	}
	if _, _, err := cs[1].(*net.UnixConn).WriteMsgUnix([]byte("x"), unix.UnixRights(0), nil); err != nil {
		t.Fatal(err)
	}
	end(cs[1])
	sock := s.Apps.socks[7]
	if rep := s.Control([]byte(`{"call":"app.revoke","app":7}`)); rep["ok"] != true {
		t.Fatal(rep)
	}
	if sock.hold(cs[0]) {
		t.Error("a connection accepted as the revoke ran would be served")
	}
	for _, c := range append(cs, busy) {
		end(c)
	}
	if c, err := net.Dial("unix", p); err == nil {
		c.Close()
		t.Fatal("a revoked socket still takes connections")
	}
}
