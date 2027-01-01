package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/broker"
	"agentbox/internal/budgets"
	"agentbox/internal/dial"
	"agentbox/internal/keys"
	"agentbox/internal/llm"
)

const (
	keysDir         = "/run/agentbox-keys"
	keysResolveSock = "/run/agentbox-rootd/resolve-keys.sock"
	keysAuditSock   = "/run/agentbox-audit/keys.sock"
	keysLedger      = "/var/lib/agentbox/keys/spend.db"
	keysPolicy      = "/var/lib/agentbox/control/keys/server-tools"
)

// cmdKeys is agentbox-keys.service (§2, §6.3, #108): the LLM broker. svc-keys.sock comes from its .socket unit; on
// rootd's register it binds the task's keys.sock in the dir rootd made, and at start it rebinds rootd's live tasks, so
// a running task survives a keys restart (§2.1), the restart a secret.set makes. rootd's budget.left there reads the
// spend a trace and the agent that pays for it have left, Cedar's budgetLeftCents (#348), and its agent.retire books a
// removed agent's spend to <name>#<N>, so a new agent of the name starts its day with none (#480). Its spend.days and
// spend.trace are for a person: what each agent spent, and what a task cost (#1132).
func cmdKeys(args []string) error {
	if err := hookGuard("keys"); err != nil {
		return err
	}
	if err := parse(flag.NewFlagSet("keys", flag.ContinueOnError), args); err != nil {
		return err
	}
	if err := serviceFilter(); err != nil {
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	ctl, ok := ls["svc-keys"]
	if !ok || len(ls) != 1 {
		return errors.New("keys: want exactly the svc-keys socket from systemd")
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY") // the unit's LoadCredentialEncrypted= values, only this uid's
	if creds == "" {
		return errors.New("keys: no CREDENTIALS_DIRECTORY: run as agentbox-keys.service, which loads the keys (#108)")
	}
	ledger, err := keys.OpenLedger(keysLedger)
	if err != nil {
		return err
	}
	defer ledger.Close()
	send := func(rec map[string]any) error { return audit.Send(keysAuditSock, rec) }
	deny := &audit.Coalescer{Send: send} // keys' own refusals and its task sockets' (§9, #428, #457): DENY_FLOOD at each revoke
	go deny.Run(context.Background())
	tr := dial.Dialer{Sock: keysResolveSock}.Transport()
	tr.DisableCompression = true // keys scans the reply as the vendor sent it
	ks := &keys.Server{Ledger: ledger, Transport: tr,
		Upstream: map[string]string{"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"},
		Key:      func(vendor string) string { return credential(creds, keys.CredName[vendor]) },
		Audit:    send, Deny: deny.Deny,
		Limits: keysLimits, ServerTools: func() []string { return readList(keysPolicy) },
		// a new Local counts the instance dirty until rootd restarted it for this process (#287); the restart waits up to a
		// minute for the last one, then for the stop and a ready new instance
		Local: &keys.Local{Socket: llm.TaskSock, MaxTokens: keys.LocalMaxTokens, Tainted: tainted,
			Recycle: func() error { return rootdKeysCall(map[string]any{"op": "llm.recycle"}, 5*time.Minute) }},
		CanaryHit: func(task string) error {
			return rootdKeysCall(map[string]any{"op": "canary.hit", "task": task}, 10*time.Second)
		}}
	if b := os.Getenv("AGENTBOX_TEST_KEYS_DENY_BETA"); b != "" {
		ks.DenyBetas = strings.Split(b, ",") // test VMs only: see Claude Code retry without a beta it sends (#18)
		log.Printf("keys: refusing beta values %v (AGENTBOX_TEST_KEYS_DENY_BETA)", ks.DenyBetas)
	}
	s := &broker.Server{Name: "keys", Dir: keysDir, By: "keys", Handler: ks.Handler, Format: ks.Format,
		AgentIDs: func(a string) (uint32, uint32, error) { return uidOf("ag-" + a) }, BudgetLeft: ks.BudgetLeft, Retire: ledger.Retire,
		Spend: ks.Spend, TraceSpend: ks.TraceSpend,
		Deny: deny.Deny, Revoked: deny.Flush}
	if err := rebindLive(keysResolveSock, 10*time.Second, s.Rebind); err != nil {
		return err
	}
	for v, n := range keys.CredName {
		log.Printf("keys: %s key %s", v, map[bool]string{true: "set", false: "not set (agentbox secret set --name " + n + ")"}[credential(creds, n) != ""])
	}
	sdNotify("READY=1")
	return s.ServeControl(ctl)
}

// credential is one loaded credential's value, read at each use: a secret.set restarts the unit with the new one.
func credential(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// keysLimits are one request's caps (§6.3): the agent's day share and the box cap from the shares rootd writes, with
// every agent's share and when rootd split the cap, and the trace budget from budgets.toml.
func keysLimits(agent string) (keys.Limits, error) {
	return limitsFrom(budgets.SharesPath, budgets.Path, agent)
}

func limitsFrom(shares, budgetsFile, agent string) (keys.Limits, error) {
	sh, err := budgets.ReadShares(shares)
	if err != nil {
		return keys.Limits{}, err
	}
	b, err := budgets.Read(budgetsFile)
	if err != nil {
		return keys.Limits{}, err
	}
	share, capped := sh.Of(agent)
	lim := keys.Limits{Agent: keys.Cents(share), Capped: capped, Trace: keys.Cents(b.Get("keys.trace_cents")), Box: keys.Cents(sh.CapCents),
		Split: map[string]int64{}, SplitAt: sh.At}
	for a, c := range sh.Agents {
		lim.Split[a] = keys.Cents(c)
	}
	return lim, nil
}

// readList is a file's non-comment lines; a missing file is none.
func readList(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// rootdKeysCall is one request on resolve-keys.sock.
func rootdKeysCall(req map[string]any, timeout time.Duration) error {
	line, err := lineCall(keysResolveSock, req, timeout)
	if err != nil {
		return err
	}
	var rep struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(line, &rep) != nil || !rep.OK {
		return fmt.Errorf("rootd %s: %s", req["op"], rep.Reason)
	}
	return nil
}

// tainted is rootd's view of a task's effective taint, for the local LLM's instance taint (§6.3). rootd answers
// unavailable only when auditd, which holds the taint, did not answer it (#287).
func tainted(task string) (bool, error) {
	line, err := lineCall(keysResolveSock, map[string]any{"op": "task.tainted", "task": task}, 10*time.Second)
	if err != nil {
		return true, err
	}
	return taintReply(line)
}

func taintReply(line []byte) (bool, error) {
	var rep struct {
		OK      bool   `json:"ok"`
		Tainted bool   `json:"tainted"`
		Reason  string `json:"reason"`
	}
	switch {
	case json.Unmarshal(line, &rep) != nil:
		return true, errors.New("rootd task.tainted: a reply that is not JSON")
	case !rep.OK && rep.Reason == "unavailable":
		return true, fmt.Errorf("%w: rootd task.tainted: %s", keys.ErrAuditUnavailable, rep.Reason)
	case !rep.OK:
		return true, fmt.Errorf("rootd task.tainted: %.64q", rep.Reason)
	}
	return rep.Tainted, nil
}

// cmdSecret is `agentbox secret set --name N` (§4.3, #108): the value comes from standard input (one line, as typed at
// a hidden prompt or piped), never from argv or the environment, and the CLI never prints it.
func cmdSecret(args []string) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New("secret: expected set")
	}
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	name := fs.String("name", "", "anthropic-api-key, openai-api-key or github-token")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("secret set: --name is required")
	}
	v, _, err := secretLine("value for " + *name + " (not shown): ")
	if err != nil {
		return err
	}
	line, err := adminLine(map[string]any{"op": "secret.set", "name": *name, "value": v}, "secret set")
	fmt.Print(printable(string(line)))
	var rep struct {
		Service  string
		Unlisted []string
	}
	if err == nil && json.Unmarshal(line, &rep) == nil {
		for _, h := range rep.Unlisted { // without it the value is of no use yet (#1131). Not on stdout: scripts read the reply there
			fmt.Fprint(os.Stderr, printable(fmt.Sprintf("%s may not reach %s yet. Allow it: agentbox egress allow --svc %s --entry %s\n",
				rep.Service, h, strings.TrimPrefix(rep.Service, "agentbox-"), h)))
		}
	}
	return err
}
