package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/seccomp"
)

const (
	auditAgentboxdSock = "/run/agentbox-audit/agentboxd.sock"
	gateDir            = "/run/agentbox-gate"
	svcGateSock        = "/run/agentbox-rootd/svc-gate.sock"
	rootdGateSock      = "/run/agentbox-rootd/rootd.sock"
	cedarWait          = 2 * time.Second // each of Cedar's context sources, per hop (§5.2)
)

// releaseGen is the running release's gen/: <release>/bin/agentbox, then <release>/gen.
func releaseGen() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(exe)), "gen")
}

// cmdAgentboxd is agentboxd.service (§2): the task gate. svc-gate.sock comes from its .socket unit.
func cmdAgentboxd(args []string) error {
	fs := flag.NewFlagSet("agentboxd", flag.ContinueOnError)
	genDir := fs.String("gen-dir", releaseGen(), "the generated op registry files agentboxd checks at start")
	rootdSock := fs.String("rootd-socket", rootdGateSock, "rootd.sock, where gate requests go")
	policyFile := fs.String("policy", policy.CustomPath, "the custom Cedar forbids agentboxd loads with Appendix D (another file only for tests)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := serviceFilter(); err != nil {
		return err
	}
	if err := ops.Check(*genDir); err != nil {
		return fmt.Errorf("op registry mismatch, refusing to start (§5.1): %v", err)
	}
	log.Printf("op registry matches %s: %d ops, digest %s", *genDir, len(ops.Registry), ops.Digest())
	load := func() (*policy.Set, error) { return policy.LoadFile(*policyFile) }
	set, err := load()
	if err != nil {
		return fmt.Errorf("the Cedar policy set does not load, refusing to start (§5.2): %v; %s", err, policy.Fix(*policyFile))
	}
	log.Printf("policy set loaded from %s: %s", *policyFile, set)
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	ctl, ok := ls["svc-gate"]
	if !ok || len(ls) != 1 {
		return errors.New("agentboxd: want exactly the svc-gate socket from systemd")
	}
	send := func(rec map[string]any) error { return audit.Send(auditAgentboxdSock, rec) }
	deny := &audit.Coalescer{Send: send} // Cedar's DENY records (§9): DENY_FLOOD{by: cedar} at each task's revoke
	go deny.Run(context.Background())
	s := &gate.Server{Dir: gateDir, Forward: func(req map[string]any) ([]byte, error) { return lineCall(*rootdSock, req, forwardWait(req)) },
		AgentIDs: func(agent string) (uint32, uint32, error) { return uidOf("ag-" + agent) }, CLIs: []string{"claude", "codex"},
		Taint: send, LoadPolicy: load, Deny: deny.Deny, Revoked: deny.Flush,
		// Cedar's context (§5.2): each request's taint view from auditd and spend left from rootd, 2 s per hop
		TaintGet: func(holder string) ([]byte, error) {
			return lineCall(auditAgentboxdSock, map[string]any{"type": "taint.get", "holder": holder}, cedarWait)
		},
		BudgetLeft: func(task string) ([]byte, error) {
			return lineCall(*rootdSock, map[string]any{"op": "budget.left", "task": task}, cedarWait)
		}}
	s.Policy.Store(set)
	if os.Getenv("AGENTBOX_TEST_CLI") == "sh" {
		s.CLIs = append(s.CLIs, "sh") // test boxes only: the prompt runs as a shell script in the task
	}
	// test boxes only: rootd's test file.write effect, whose paths under /srv/<agent>/ are the agent's own app, and the
	// ops Cedar sees as escalated by risk
	if s.TestApps = os.Getenv("AGENTBOX_TEST_GATE_EFFECT") != ""; s.TestApps {
		log.Printf("Cedar: a path under /srv/<agent>/ is that agent's own app (AGENTBOX_TEST_GATE_EFFECT)")
	}
	if r := os.Getenv("AGENTBOX_TEST_RISK_OPS"); r != "" {
		s.RiskOps = strings.Split(r, ",")
		log.Printf("Cedar: riskEscalated for %v (AGENTBOX_TEST_RISK_OPS)", s.RiskOps)
	}
	if err := rebindLive(*rootdSock, 10*time.Second, s.Rebind); err != nil {
		return err
	}
	sdNotify("READY=1")
	return s.ServeControl(ctl)
}

// forwardWait is how long agentboxd waits for rootd's reply to a request it forwards: a task op's opWait, and 60 s for
// anything else.
func forwardWait(req map[string]any) time.Duration {
	if name, _ := req["name"].(string); req["op"] == "task.op" {
		return opWait(name)
	}
	return 60 * time.Second
}

// opWait is how long a task op of name may take to answer: 20 min for a repo.push, which a standing push policy lets
// run before rootd replies (§5.3), and 60 s for any other.
func opWait(name string) time.Duration {
	if name == "repo.push" {
		return 20 * time.Minute
	}
	return 60 * time.Second
}

// rebindLive is a service's last start step (§2.1): it asks rootd for its live tasks (task.list_live) and registers
// each again. A list it can't get, or that rootd refuses, fails the start before READY=1, and the unit's
// Restart=always starts it again: rootd registers a task only at task.start, so a start that went on would leave every
// live task without its socket (#213).
func rebindLive(sock string, wait time.Duration, rebind func([]byte) error) error {
	l, err := lineCall(sock, map[string]any{"op": "task.list_live"}, wait)
	if err != nil {
		return fmt.Errorf("task.list_live: %v", err)
	}
	return rebind(l)
}

// serviceFilter installs the service btrfs filter (§2 Common hardening) before a non-root service does anything else.
// A service that can't install it refuses to start.
func serviceFilter() error {
	before, after, err := seccomp.InstallService()
	if err != nil {
		return fmt.Errorf("refusing to start without the service filter: %v", err)
	}
	log.Printf("service filter installed: Seccomp_filters %d -> %d", before, after)
	return nil
}

// checkDenial runs the in-task check (§5.6 Integrity) on a gate reply line, as the in-task binary will: a -32010 error
// whose denial fails it for the request sent, or whose message is not its code, is an error.
func checkDenial(req, line []byte) error {
	var rep struct {
		Error *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(line, &rep) != nil || rep.Error == nil || rep.Error.Code != ops.RPCDenial {
		return nil
	}
	var r struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	json.NewDecoder(bytes.NewReader(req)).Decode(&r) // the first value, as the gate reads it
	if r.Params == nil {
		r.Params = json.RawMessage("{}")
	}
	if d, w, ok := ops.CheckDenial(r.Method, r.Params, rep.Error.Data); !ok || d.Code != rep.Error.Message {
		return fmt.Errorf("gate call: the denial fails the in-task check: %s", w)
	}
	return nil
}

// encodeLine is req as one line with no HTML escaping: json.Marshal would turn each <, > and & in forwarded args or a
// task new prompt into 6 bytes, so a request the gate or the CLI accepted could pass rootd's line limit.
func encodeLine(req any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(req) // Encode ends the line with '\n'
	return b.Bytes()
}

// lineCall sends one JSON line on a Unix socket and returns the reply line.
func lineCall(sock string, req any, timeout time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(encodeLine(req)); err != nil {
		return nil, err
	}
	return bufio.NewReader(c).ReadBytes('\n')
}

// cmdGate is the gate's operator and test CLI: list names the tasks agentboxd serves, from svc-gate.sock, as root; call
// is a task-side client that sends JSON-RPC lines on a gate socket. Only rootd's task.start registers a task (#23).
func cmdGate(args []string) error {
	if len(args) == 0 {
		return errors.New("gate: expected list or call")
	}
	fs := flag.NewFlagSet("gate "+args[0], flag.ContinueOnError)
	var req map[string]any
	switch args[0] {
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req = map[string]any{"call": "list"}
	case "call":
		sock := fs.String("socket", "", "the task's gate.sock")
		if err := fs.Parse(args[1:]); err != nil {
			return errUsage
		}
		if *sock == "" || fs.NArg() == 0 {
			return errors.New("gate call: --socket and at least one JSON-RPC request are required")
		}
		if err := oneLineEach("gate call", fs.Args()); err != nil {
			return err
		}
		c, err := net.DialTimeout("unix", *sock, 10*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for _, r := range fs.Args() {
			var m struct {
				Method string `json:"method"`
			}
			json.Unmarshal([]byte(r), &m)
			c.SetDeadline(time.Now().Add(opWait(m.Method) + 10*time.Second)) // past agentboxd's own wait, so its reply comes first
			if _, err := c.Write([]byte(strings.TrimSpace(r) + "\n")); err != nil {
				return err
			}
			line, err := br.ReadBytes('\n')
			if err != nil {
				return fmt.Errorf("no reply: %v", err)
			}
			os.Stdout.Write(line)
			if err := checkDenial([]byte(r), line); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("gate: unknown subcommand %q", args[0])
	}
	line, err := lineCall(svcGateSock, req, 10*time.Second)
	if err != nil {
		return err
	}
	os.Stdout.Write(line)
	var rep struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(line, &rep) != nil || !rep.OK {
		return errors.New("gate: refused")
	}
	return nil
}
