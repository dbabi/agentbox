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
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/decide"
	"agentbox/internal/gate"
	"agentbox/internal/llm"
	"agentbox/internal/mcp"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd"
	"agentbox/internal/seccomp"
	"agentbox/internal/taskrun"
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
	if err := hookGuard("agentboxd"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("agentboxd", flag.ContinueOnError)
	genDir := fs.String("gen-dir", releaseGen(), "the generated op registry files agentboxd checks at start")
	rootdSock := fs.String("rootd-socket", rootdGateSock, "rootd.sock, where gate requests go")
	policyFile := fs.String("policy", policy.CustomPath, "the custom Cedar forbids agentboxd loads with Appendix D (another file only for tests)")
	stateDB := fs.String("state-db", "/var/lib/agentbox/state/state.db", "the database with each task's prompt and result (another file only for tests)")
	memoryDB := fs.String("memory-db", "/var/lib/agentbox/memory/memory.db", "the database with the facts of shared memory (another file only for tests)")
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
	deny := &audit.Coalescer{Send: send} // Cedar's and the gate's own DENY records (§9, #457), flushed at each task's revoke
	go deny.Run(context.Background())
	decider := decide.New(llm.DecideSock)
	s := &gate.Server{Dir: gateDir, Forward: func(req map[string]any) ([]byte, error) { return lineCall(*rootdSock, req, forwardWait(req)) },
		AgentIDs: func(agent string) (uint32, uint32, error) { return uidOf("ag-" + agent) },
		CLIs:     slices.Sorted(maps.Keys(taskrun.CLIFloors)), // a task runs no agent CLI that has no floor (#122)
		Audit:    send, LoadPolicy: load, Deny: deny.Deny, Revoked: deny.Flush,
		// Cedar's context (§5.2): each request's taint view from auditd and spend left from rootd, 2 s per hop
		TaintGet: func(holder string) ([]byte, error) {
			return lineCall(auditAgentboxdSock, map[string]any{"type": "taint.get", "holder": holder}, cedarWait)
		},
		BudgetLeft: func(task string) ([]byte, error) {
			return lineCall(*rootdSock, map[string]any{"op": "budget.left", "task": task}, cedarWait)
		},
		// and the present epoch of a workspace, which ends the facts that are bound to an older one (§8)
		TaintSubject: func(subject string) ([]byte, error) {
			return lineCall(auditAgentboxdSock, map[string]any{"type": "taint.subject", "subject": subject}, cedarWait)
		},
		// decide's instance (§5.5, #31): with no model there is no socket, and decide is off
		Risk: decider.Risk, Speed: decider.Speed}
	s.Policy.Store(set)
	if os.Getenv("AGENTBOX_TEST_CLI") == "sh" {
		s.CLIs = append(s.CLIs, "sh") // test boxes only: the prompt runs as a shell script in the task
	}
	// test boxes only: the app names Cedar sees as missing, and the ops Cedar sees as escalated by risk
	apps, err := missingApps(os.Getenv("AGENTBOX_TEST_MISSING_APPS"))
	if err != nil {
		return err
	}
	if s.MissingApps = apps; len(apps) > 0 {
		log.Printf("Cedar: the apps %v are missing, owned by no agent (AGENTBOX_TEST_MISSING_APPS)", apps)
	}
	if r := os.Getenv("AGENTBOX_TEST_RISK_OPS"); r != "" {
		s.RiskOps = strings.Split(r, ",")
		log.Printf("Cedar: riskEscalated for %v (AGENTBOX_TEST_RISK_OPS)", s.RiskOps)
	}
	s.PadLog = os.Getenv("AGENTBOX_TEST_PAD_LOG") // test boxes only: a file in /run/agentbox-gate, where agentboxd may write
	// before it asks rootd for the live tasks: it brings their rows up to date with that list
	db, err := bus.Open(*stateDB)
	if err != nil {
		return stateError(err)
	}
	defer db.Close()
	if err := s.UseState(db); err != nil {
		return stateError(err)
	}
	facts, err := memory.Open(*memoryDB)
	if err != nil { // no reason to stop the gate of every task
		log.Printf("no operation on shared memory works, and each tries to open it again: %v", err)
	}
	defer facts.Close()
	hold := os.Getenv("AGENTBOX_TEST_PURGE_HOLD") // test boxes only: while this file exists, a purge waits between its two steps
	facts.Hold = func() { rootd.HoldWhile(hold, "a purge has deleted its fact and waits (AGENTBOX_TEST_PURGE_HOLD)") }
	s.UseMemory(facts)
	if err := rebindLive(*rootdSock, 10*time.Second, s.Rebind); err != nil {
		return err
	}
	sdNotify("READY=1")
	go s.Triage() // the onfailure queue's triage tasks (#755)
	go s.Keep(context.Background())
	go decider.Measure(context.Background()) // whether this box is fast enough for decide (#983)
	return s.ServeControl(ctl)
}

// stateError is a start without state.db: no task can start then, and no result be kept. A setting that reads back wrong
// is a refusal, since the next start would find the same.
func stateError(err error) error {
	if errors.Is(err, bus.ErrSetting) {
		return fmt.Errorf("agentboxd: %w, %w", err, rootd.ErrRefused)
	}
	return fmt.Errorf("agentboxd does not start without its database: %w", err)
}

// missingApps reads AGENTBOX_TEST_MISSING_APPS (#746): comma-separated app names, which Cedar sees as missing on a test
// box. The hook only takes permits away. A name that is no app name refuses agentboxd's start, so a gate's typo
// never passes as a check of Cedar's missing permit.
func missingApps(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	names := strings.Split(v, ",")
	for _, n := range names {
		if !ops.KindApp.Valid(n) {
			return nil, fmt.Errorf("agentboxd: AGENTBOX_TEST_MISSING_APPS entry %q is not an app name, %w", n, rootd.ErrRefused)
		}
	}
	return names, nil
}

// forwardWait is how long agentboxd waits for rootd's reply to a request it forwards: a task op's ops.OpWait, and 60 s
// for anything else.
func forwardWait(req map[string]any) time.Duration {
	if name, _ := req["name"].(string); req["op"] == "task.op" {
		return ops.OpWait(name)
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
// is a task-side client that sends JSON-RPC lines on a gate socket and relays each reply through the in-task check,
// writing the log entry and witness line of each denial it prints (#101). Only rootd's task.start registers a task (#23).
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
			method, params, id := mcp.Request([]byte(r))
			c.SetDeadline(time.Now().Add(ops.OpWait(method) + 10*time.Second)) // past agentboxd's own wait, so its reply comes first
			l := strings.TrimSpace(r)
			n, err := c.Write([]byte(l + "\n"))
			if err != nil && n == 0 {
				return err
			}
			// a gate that stopped reading the line, after a cap, may still have answered it (#355)
			line, err := mcp.ReadLine(br)
			if err != nil && !errors.Is(err, mcp.ErrLong) {
				return fmt.Errorf("no reply: %v", err)
			}
			// the in-task check (§5.6 Integrity), as agentbox mcp runs it, of the line it sent: only a reply that passes is
			// printed, as the gate encodes one, and any tool in a task can run this
			rep := mcp.Check(method, params, id, ops.Sent{Over: len(l) > gate.RequestCap(method), Unread: len(l) > gate.MaxAskRequest, Unfinished: n <= len(l)}, line)
			os.Stdout.Write(append(rep.Line(), '\n'))
			if rep.Denial != nil {
				inTask.RecordLine(*rep.Denial, rep.Witness)
			}
			if rep.Refused {
				return errors.New("gate call: the reply fails the in-task check")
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
