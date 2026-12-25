// Command relay is hack/v53-gate.sh's stand-in for agentbox-llm@decide (#32), on test VMs only: on decide's Unix socket
// it answers each question with the reply the gate chose, through internal/decide/decidetest, so the gate makes an ask
// escalate, puts a canary in its label or gives no digit, with no word of it in the op's args. It logs each request's op,
// one a line, so the gate counts decide's calls.
//
//	relay SOCKET REPLY LOG
//
// REPLY is a file, read again for each request: "<digit> <p>", the digit at probability p, or a word, which is no answer
// of decide's. With no file it is "1 0.95", a routine op.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"

	"agentbox/internal/decide/decidetest"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: relay SOCKET REPLY LOG")
	}
	f, err := os.OpenFile(os.Args[3], os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("unix", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(relay(os.Args[2], f).Serve(ln))
}

// relay answers with what file holds, and names each request's op in w.
func relay(file string, w io.Writer) *decidetest.Server {
	return &decidetest.Server{Answer: func(r decidetest.Request) []byte {
		fmt.Fprintln(w, r.Op)
		b, err := os.ReadFile(file)
		if err != nil {
			b = []byte("1 0.95")
		}
		var d int
		var p float64
		if n, _ := fmt.Sscan(string(b), &d, &p); n == 2 {
			return decidetest.Digit(d, p)
		}
		return decidetest.Reply(strings.TrimSpace(string(b)), nil)
	}}
}
