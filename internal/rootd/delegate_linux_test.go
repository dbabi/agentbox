package rootd

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"testing"
)

func init() {
	gateSock = func(t *testing.T, s *server) func([]byte) []byte {
		lookup := lookupUID
		t.Cleanup(func() { lookupUID = lookup })
		lookupUID = func(n string) (uint32, bool) {
			if n == "agentbox" {
				return uint32(os.Getuid()), true
			}
			return lookup(n)
		}
		return func(line []byte) []byte {
			cli, srv := pair(t)
			defer cli.Close()
			go s.serve(sockGate, srv)
			_, err := cli.Write(append(line, '\n'))
			out, rerr := bufio.NewReader(cli).ReadBytes('\n')
			if err != nil || rerr != nil {
				t.Errorf("rootd.sock: %v, %v after %s", err, rerr, line)
			}
			return out
		}
	}
}

// rootd.sock takes a send from agentboxd's uid alone: another peer gets no reply, and no child.
func TestSendPeer(t *testing.T) {
	b := newBusRig(t)
	l, err := json.Marshal(b.request(b.human(t, "claude", 0, ""), "bus.task.send", to("codex")))
	if err != nil {
		t.Fatal(err)
	}
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid()) + 1}, nil)
	cli, srv := pair(t)
	go b.s.serve(sockGate, srv)
	cli.Write(append(l, '\n'))
	if out, _ := io.ReadAll(cli); len(out) != 0 || b.left().delegations != 0 {
		t.Errorf("a peer that is not agentboxd got %q and left %+v", out, b.left())
	}
}
