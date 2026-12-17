package rootd

import (
	"errors"
	"os"
	"strconv"
	"testing"
	"time"
)

// #273: the sockets come from the units, so a missing, miscounted or unexpected one is a refusal, which systemd never
// restarts, not an error rootd would hit again at every restart.
func TestListenersRefuse(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	for _, env := range [][3]string{
		{"", "", ""},                  // not run by systemd
		{pid, "0", ""},                // no sockets
		{pid, "2", "admin"},           // a name short
		{pid, "1", "resolve-unknown"}, // a socket rootd has no use for
	} {
		t.Setenv("LISTEN_PID", env[0])
		t.Setenv("LISTEN_FDS", env[1])
		t.Setenv("LISTEN_FDNAMES", env[2])
		if _, err := listeners(); !errors.Is(err, ErrRefused) {
			t.Errorf("LISTEN_PID=%q LISTEN_FDS=%q LISTEN_FDNAMES=%q: %v", env[0], env[1], env[2], err)
		}
	}
}

// asIDs makes lookupUID and lookupGID name the users and groups in uids and gids, and no others, for the test.
func asIDs(t *testing.T, uids, gids map[string]uint32) {
	u, g := lookupUID, lookupGID
	t.Cleanup(func() { lookupUID, lookupGID = u, g })
	lookupUID = func(n string) (uint32, bool) { id, ok := uids[n]; return id, ok }
	lookupGID = func(n string) (uint32, bool) { id, ok := gids[n]; return id, ok }
}

// #595: a peer that closes with rootd's reply unread makes rootd's next read fail with ECONNRESET, which ReadMsgUnix
// returns as -1 bytes; serve ends that connection and goes on serving the others, on every socket.
func TestServePeerGone(t *testing.T) {
	me := uint32(os.Getuid())
	asIDs(t, map[string]uint32{"agentbox-audit": me, "agentbox": me, "agentbox-proxy": me}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	s := &server{}
	for _, sock := range []string{sockAdmin, sockSeal, sockGate, "resolve-proxy"} {
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() { s.serve(sock, srv); close(done) }()
		cli.Write([]byte(`{"op":"x"}` + "\n"))
		time.Sleep(100 * time.Millisecond) // the reply is written, and never read
		cli.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: serve still runs after its peer left", sock)
		}
	}
}
