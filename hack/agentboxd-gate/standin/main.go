// Command standin is hack/agentboxd-gate.sh's stand-in for agentbox-llm@decide (#31), on test VMs only: it answers
// decide's question on a Unix socket with internal/decide/decidetest, by a marker in the op's text, and logs each
// request's op, one line each, so the gate counts decide's calls.
//
//	standin SOCKET LOG
//
// GATE-RISK-4 in the text: the digit 4 at 0.8; GATE-SLOW-4: the same 500 ms later; GATE-BAD: a word, no digit; else
// the digit 1 at 0.95.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"agentbox/internal/decide/decidetest"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: standin SOCKET LOG")
	}
	os.Remove(os.Args[1])
	ln, err := net.Listen("unix", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	s := &decidetest.Server{Answer: func(r decidetest.Request) []byte {
		fmt.Fprintln(f, r.Op)
		switch {
		case strings.Contains(r.User, "GATE-SLOW-4"):
			time.Sleep(500 * time.Millisecond)
			return decidetest.Digit(4, 0.8)
		case strings.Contains(r.User, "GATE-RISK-4"):
			return decidetest.Digit(4, 0.8)
		case strings.Contains(r.User, "GATE-BAD"):
			return decidetest.Reply("Low", map[string]float64{"Low": 1})
		}
		return decidetest.Digit(1, 0.95)
	}}
	log.Fatal(s.Serve(ln))
}
