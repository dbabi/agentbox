package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/ids"
	"agentbox/internal/image/pull"
	"agentbox/internal/ntfy"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/kernelfloor"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/resolve"
)

// AdminSocket is rootd-admin.sock (§2.1): root and agentbox-admin members. Tests point it at a stand-in.
var AdminSocket = "/run/agentbox-rootd/rootd-admin.sock"

// cmdRootd is agentbox-rootd.service.
func cmdRootd(args []string) error {
	if err := hookGuard("rootd"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("rootd", flag.ContinueOnError)
	cfg := rootd.Config{DB: fw.RootdDB, EgressDir: resolve.EgressDir, AuditDir: auditDir,
		AuditSocket: "/run/agentbox-audit/rootd.sock", SealCrash: crashHook(), Version: version} // P's floorVersion (#347)
	fs.DurationVar(&cfg.ElementTimeout, "element-timeout", 10*time.Minute, "dst set element timeout (Appendix B: 10m; shorter only for test VMs)")
	fs.DurationVar(&cfg.RefillInterval, "refill-interval", 5*time.Minute, "timer refill and ntfy_dst refresh (§6.1: 5m)")
	fs.DurationVar(&cfg.SweepInterval, "sweep-interval", time.Hour, "the Go module caches' nested-subvolume sweep and the CAS sweep (§4.1, §5.2: 1h; shorter only for test VMs)")
	if exe, err := os.Executable(); err == nil {
		cfg.GenDir = filepath.Join(filepath.Dir(filepath.Dir(exe)), "gen") // <release>/bin/agentbox: the same release's gen/
	}
	fs.StringVar(&cfg.GenDir, "gen-dir", cfg.GenDir, "the generated op registry files rootd checks at start")
	fs.StringVar(&cfg.AuditDir, "audit-dir", cfg.AuditDir, "the audit segments rootd creates and seals (another dir only for test VMs)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if cfg.ElementTimeout < 10*time.Second || cfg.ElementTimeout > 10*time.Minute || cfg.RefillInterval < 5*time.Second || cfg.RefillInterval >= cfg.ElementTimeout {
		return errors.New("rootd: need 10s <= --element-timeout <= 10m and 5s <= --refill-interval < --element-timeout (ntfy_dst must refresh before it expires)")
	}
	if cfg.SweepInterval < 5*time.Second || cfg.SweepInterval > time.Hour {
		return errors.New("rootd: need 5s <= --sweep-interval <= 1h")
	}
	cfg.TestWrite, cfg.RawAudit = testEffects()
	apps, err := testApps(os.Getenv("AGENTBOX_TEST_APPS")) // the gates' apps, made as a deploy would; test VMs only
	if err != nil {
		return err
	}
	cfg.TestApps = apps
	cfg.QuotaHold = os.Getenv("AGENTBOX_TEST_QUOTA_HOLD") // hack/accounts-gate.sh holds a qgroup repair open; test VMs only
	cfg.ClaimHold = os.Getenv("AGENTBOX_TEST_CLAIM_HOLD") // hack/pending-gate.sh holds the runner before each claim; test VMs only
	cfg.BatchHold = os.Getenv("AGENTBOX_TEST_BATCH_HOLD") // hack/git-gate.sh holds the runner between a batch's members; test VMs only
	cfg.OSHold = os.Getenv("AGENTBOX_TEST_OS_HOLD")       // hack/osexec-gate.sh holds an os row before a step of its build (#29); test VMs only
	cfg.AppHold = os.Getenv("AGENTBOX_TEST_APP_HOLD")     // hack/app-gate.sh holds an app op in its app's lock (#752); test VMs only
	// hack/apply-gate.sh's closures change the kernel, systemd, dracut and shim, which the protected floor refuses: this lets
	// os.plan's change protected packages, root's with now (#740) and one that an approver signs (#742), and nothing else;
	// test VMs only
	cfg.OSProtected = os.Getenv("AGENTBOX_TEST_OS_PROTECTED") == "1"
	cfg.PadLog = os.Getenv("AGENTBOX_TEST_PAD_LOG")            // hack/v53-gate.sh times every padded reply (C-G7); test VMs only
	if v := os.Getenv("AGENTBOX_TEST_COMMIT_DELAY"); v != "" { // hack/v53-gate.sh slowwriter: rootd.db as on a slow disk (#623); test VMs only
		if cfg.CommitDelay, err = time.ParseDuration(v); err != nil || cfg.CommitDelay <= 0 || cfg.CommitDelay > time.Second {
			return fmt.Errorf("rootd: AGENTBOX_TEST_COMMIT_DELAY %q is no time up to 1s, %w", v, rootd.ErrRefused)
		}
	}
	cfg.Tasks = rootd.DefaultTaskConfig()
	cfg.Tasks.NoLaunch = os.Getenv("AGENTBOX_TEST_NO_LAUNCH") == "1"  // a gate drives a task's sockets with no task behind them; test VMs only
	cfg.Tasks.SnapshotHold = os.Getenv("AGENTBOX_TEST_SNAPSHOT_HOLD") // hack/workspace-gate.sh holds a snapshot in its lock (#30); test VMs only
	// hack/gate.sh, for the suites older than the box-built task image (#757): tasks run the release's stub skeleton with
	// the host's /usr, and rootd builds no image. Test VMs only.
	if os.Getenv("AGENTBOX_TEST_NO_IMAGE_BUILD") == "1" {
		cfg.Tasks.StubImage()
	}
	// hack/taskenv-gate.sh: tasks run an image the gate builds, with the pinned Go, and loads into each agent's podman,
	// instead of either. Test VMs only.
	if img := os.Getenv("AGENTBOX_TEST_TASK_IMAGE"); img != "" {
		cfg.Tasks.Image, cfg.Tasks.HostUsr, cfg.Tasks.EnsureImage = img, nil, nil // the gate loads the image
	}
	cfg.Tailscale = os.Getenv("AGENTBOX_TEST_TAILSCALE") // hack/phone-gate.sh's stand-in CLI; test VMs only
	// hack/apply-gate.sh proposed and hack/osplan-gate.sh: test origins the planner adds to the release's (#739); test
	// VMs only, as hookGuard checked
	if f := os.Getenv("AGENTBOX_TEST_OS_ORIGINS"); f != "" {
		t, err := osplan.ReadTestOrigins(f)
		if err != nil {
			return err
		}
		cfg.TestOrigins = t
	}
	// hack/kernel-gate.sh (#116): the kernel floor in place of the release's, and a signed index the kernel step reads in
	// place of resolute-security's; test VMs only. One it can't read refuses the start, so a typo never passes as no hook.
	cfg.KernelFloor = os.Getenv("AGENTBOX_TEST_KERNEL_FLOOR")
	if v, _, _ := kernelfloor.Release(cfg.KernelFloor + "-generic"); v != cfg.KernelFloor {
		return fmt.Errorf("rootd: AGENTBOX_TEST_KERNEL_FLOOR %q is no kernel version, %w", cfg.KernelFloor, rootd.ErrRefused)
	}
	if f := os.Getenv("AGENTBOX_TEST_KERNEL_INDEX"); f != "" {
		if cfg.TestKernelIndex, err = osplan.ReadTestIndex(f); err != nil {
			return fmt.Errorf("rootd: AGENTBOX_TEST_KERNEL_INDEX: %v, %w", err, rootd.ErrRefused)
		}
	}
	// hack/image-gate.sh's registry (#173): the one private <ip>:<port> a pull unit may reach; test VMs only, as hookGuard
	// checked. One that is no address refuses the start, so a typo never passes as a box with no gate registry.
	cfg.TestRegistry = os.Getenv("AGENTBOX_TEST_REGISTRY")
	if err := pull.TestRegistry(cfg.TestRegistry); err != nil {
		return fmt.Errorf("rootd: %v, %w", err, rootd.ErrRefused)
	}
	cfg.Publish = func(title, msg, click string) error {
		return ntfy.Alert(ntfy.Socket, ntfy.TokenPath, ntfy.TopicPath, title, msg, click)
	}
	return rootd.Run(cfg)
}

// testEffects is the agentboxd gate's fault injection (hack/agentboxd-gate.sh), unset in production. file.write's own
// executor writes under an app's store (#28); AGENTBOX_TEST_GATE_EFFECT=<dir> gives it a test executor in its place, for
// the gates whose agents have no app's file to write: it writes the content to <dir>/<op id>, which shows whether an
// effect ran. AGENTBOX_TEST_AUDIT_RAW=1 sends INTENT args without their audit classes.
func testEffects() (rootd.Effect, bool) {
	dir := os.Getenv("AGENTBOX_TEST_GATE_EFFECT")
	raw := os.Getenv("AGENTBOX_TEST_AUDIT_RAW") == "1"
	if dir == "" {
		return nil, raw
	}
	return func(id string, args map[string]any) (map[string]any, error) {
		c, _ := args["content"].(string)
		return nil, os.WriteFile(filepath.Join(dir, id), []byte(c), 0o600)
	}, raw
}

// testApps reads AGENTBOX_TEST_APPS (#746): comma-separated <agent>/<app> pairs, each an agent name and an app name.
// One that is neither refuses rootd's start, so a gate's typo never passes as a box with no apps.
func testApps(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		agent, app, ok := strings.Cut(p, "/")
		if !ok || !accounts.ValidName(agent) || !accounts.ValidApp(app) {
			return nil, fmt.Errorf("rootd: AGENTBOX_TEST_APPS entry %q is not <agent>/<app>, %w", p, rootd.ErrRefused)
		}
		out = append(out, p)
	}
	return out, nil
}

// cmdEgress is the admin CLI for the egress lists (§6.2), over rootd-admin.sock. For the proxy's lists, allow [--agent A]
// HOST:PORT [--ack-secrets N] makes the net.allow_domain P that an approver signs on the laptop, for agent A's own list
// or common.list, and prints its id and the laptop step; remove [--agent A] HOST:PORT takes the entry off at once
// (#359). --svc keys|git --entry HOST:PORT edits the brokers' service.list at once, as before.
func cmdEgress(args []string) error {
	if len(args) == 0 {
		return errors.New("egress: expected list, allow, remove or refill")
	}
	fs := flag.NewFlagSet("egress "+args[0], flag.ContinueOnError)
	req := map[string]any{}
	switch args[0] {
	case "allow", "remove":
		svc := fs.String("svc", "", "keys or git: an edit of that broker's service.list, with --entry")
		entry := fs.String("entry", "", "host:port, with --svc")
		agent := fs.String("agent", "", "the agent whose own list the entry goes on or off (default: common.list, which every agent reaches)")
		ack := new(int)
		if args[0] == "allow" {
			fs.IntVar(ack, "ack-secrets", 0, "grant although the workspace scans found this many credentials that work against the host (the count the refusal reported)")
		}
		// HOST:PORT goes between the flags or after them
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return err
			}
			return errUsage
		}
		var pos []string
		if rest := fs.Args(); len(rest) > 0 {
			pos = rest[:1]
			if err := parse(fs, rest[1:]); err != nil {
				return err
			}
		}
		req["op"] = "egress." + args[0]
		switch {
		case *svc != "":
			if *entry == "" || *agent != "" || *ack != 0 || len(pos) > 0 {
				return fmt.Errorf("egress %s: --svc takes --entry HOST:PORT and nothing else", args[0])
			}
			req["svc"], req["entry"] = *svc, *entry
		case *entry != "" || len(pos) != 1:
			return fmt.Errorf("egress %s: give one HOST:PORT, or --svc keys|git --entry HOST:PORT", args[0])
		default:
			e, err := resolve.ParseEntry(pos[0])
			if err != nil {
				return fmt.Errorf("egress %s: %v", args[0], err)
			}
			req["host"], req["port"] = e.Host, e.Port
			if *agent != "" {
				req["agent"] = *agent
			}
			if *ack != 0 {
				req["ackSecrets"] = *ack
			}
		}
		if args[0] == "allow" && req["svc"] == nil {
			return pendingCall(req, "egress allow")
		}
	case "list", "refill":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req["op"] = map[string]string{"list": "egress.list", "refill": "sets.refill"}[args[0]]
	default:
		return fmt.Errorf("egress: unknown subcommand %q", args[0])
	}
	return adminCall(req, "egress")
}

// pendingCall is an admin call that makes a P an approver signs, a proxy grant or a task undo (#359, #360): rootd's
// reply line, then for the P it made the laptop step, an approver's agentbox approve of its id.
func pendingCall(req map[string]any, what string) error {
	line, err := adminLine(req, what)
	printReply(line)
	return err
}

// printReply prints rootd's reply line, and the laptop step for the P that it made, if it made one.
func printReply(line []byte) {
	fmt.Print(printable(string(line)))
	var rep struct {
		OK      bool   `json:"ok"`
		Pending string `json:"pending"`
	}
	if json.Unmarshal(line, &rep) == nil && rep.OK && ids.Is(ids.Pending, rep.Pending) {
		fmt.Printf("%s waits for an approver's signature: on the laptop, run agentbox approve %s\n", rep.Pending, rep.Pending)
	}
}

// adminCall sends one request on rootd-admin.sock, prints the reply line, and fails unless it says ok.
func adminCall(req map[string]any, what string) error {
	line, err := adminLine(req, what)
	fmt.Print(printable(string(line))) // its fields can hold names a task chose (rescan hits, secret-scan paths)
	return err
}

// adminLine is adminCall without the print: it returns the reply line.
func adminLine(req map[string]any, what string) ([]byte, error) {
	return adminLineFor(req, what, 5*time.Minute) // agent.add and agent.remove wait for agentbox-accounts.service
}

// adminLineFor is adminLine with the caller's deadline for the whole call.
func adminLineFor(req map[string]any, what string, d time.Duration) ([]byte, error) {
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(d))
	// encodeLine: a task new prompt full of '<' stays within rootd's line
	if _, err := c.Write(encodeLine(req)); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("rootd closed the connection: %v", err)
	}
	var rep struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(line, &rep) != nil || !rep.OK {
		return line, errors.New(what + ": refused")
	}
	return line, nil
}

// cmdAgent is the admin CLI for agent accounts (§4.1), over rootd-admin.sock.
func cmdAgent(args []string) error {
	if len(args) == 0 {
		return errors.New("agent: expected list, add or remove")
	}
	fs := flag.NewFlagSet("agent "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "add", "remove":
		name := fs.String("name", "", "agent name: [a-z][a-z0-9-]{0,28}, not common, service or app-*; the user is ag-<name>")
		var disk *uint64
		if args[0] == "add" {
			disk = fs.Uint64("disk-bytes", 0, "the agent's qgroup 1/N exclusive limit (default: a quarter of the pool)")
		}
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return fmt.Errorf("agent %s: --name is required", args[0])
		}
		a := map[string]any{"name": *name}
		if disk != nil && *disk != 0 {
			a["diskBytes"] = *disk
		}
		return adminCall(map[string]any{"op": "agent." + args[0], "args": a}, "agent "+args[0])
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "agent.list"}, "agent list")
	}
	return fmt.Errorf("agent: unknown subcommand %q", args[0])
}

// cmdAccounts is agentbox-accounts.service, which rootd starts after agent.add and agent.remove.
func cmdAccounts(args []string) error {
	if len(args) == 0 || args[0] != "apply" {
		return errors.New("accounts: expected apply")
	}
	if err := parse(flag.NewFlagSet("accounts apply", flag.ContinueOnError), args[1:]); err != nil {
		return err
	}
	return applyAccounts(true)
}

func applyAccounts(live bool) error {
	db, err := rootd.OpenDB(fw.RootdDB)
	if err != nil {
		return err
	}
	defer db.Close()
	return accounts.Reconcile(db, live)
}
