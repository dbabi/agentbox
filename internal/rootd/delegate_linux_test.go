package rootd

import (
	"bufio"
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
