// Command agentbox is the single binary for every agentbox service and CLI (ARCHITECTURE.md §2, §14).
// Week 1 ships the operator-side commands (seed, recovery) and, on the box, the os.apply pipeline (os); week 3 adds
// the firewall (fw, fwcheck), agentbox-auditd and `audit verify`, and agentbox-rootd with its egress CLI; week 4 adds
// agentboxd's task gate; weeks 5-6 add tasks: one container each (task, taskrun), the task env, the in-task forwarders
// and `agentbox why`, and the witness; milestone 5 adds agentbox-proxy, agentbox-keys and `secret set`; milestone 6
// adds signed approvals, with the laptop's `approve` (laptop.go) and approvald's phone page (approvald.go).
package main

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"agentbox/internal/escape"
	"agentbox/internal/fw"
	"agentbox/internal/recovery"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/seed"
	"agentbox/internal/sshd"
	"agentbox/internal/task"
)

var version = "dev"

// hack/release sets these too, in the laptop CLI of a published release: that release, for a seed without release flags.
var releaseURL, releaseSHA256, releaseKey string

const usage = `usage:
  agentbox seed [--disk-serial S] --ssh-key KEY --password-hash-file F | --password-hash H --out DIR
                [--minisign-pubkey K --release-url URL --release-sha256 HEX]   (only the laptop CLI of a published release can go without: it takes that release)
                --encryption tpm2+tang --tang-url U --tang-thp T --recovery-pub recovery.pub   (default mode)
                --encryption tpm2 --recovery-pub recovery.pub | --encryption none
                --encryption auto --recovery-pub recovery.pub   (tpm2 if the PC has a TPM, else none; only without --disk-serial, which has the installer ask on the PC's screen which disk to erase)
                [--boot uefi|bios] [--hostname agentbox] [--admin boxadmin] [--ssh-from CIDR ...] [--dev]
                [--usb agentbox.iso [--arch amd64|arm64] [--console ttyS0 ...]]
  agentbox password-hash > F   (asks for the box's admin password and prints its hash, for seed --password-hash-file F)
  agentbox recovery keygen --out DIR [--no-passphrase]   (asks for a passphrase for recovery.key)
  agentbox recovery decrypt --key recovery.key --in recovery.bin --out -   (or --out FILE: a new 0600 file)
  agentbox export --to recovery.pub|-   (admin, on the box: once an approver signs it with agentbox approve, the agents' workspaces, repos, facts and messages and the audit log, encrypted to that key, on stdout)
  agentbox export verify --key recovery.key --in FILE   (on the laptop: whether FILE is a whole export that this key opens, and what it holds)
  agentbox export decrypt --key recovery.key --in FILE | ssh BOX agentbox import   (import: admin, on a box that never had an agent: restores the export that comes on stdin, all of it tainted)
  agentbox os plan --install PKG[=VER] ... | --remove PKG ...   (admin, on the box: the change runs once an approver signs it with agentbox approve)
  agentbox os unit enable|disable UNIT | rollback GEN | update   (admin: asked the same way; update installs every newer package, protected ones too)
  agentbox os update-policy --policy delta|off   (admin: update.policy.set; delta, once an approver signs it, has the box install its updates by itself at night)
  agentbox os apply --install PKG[=VER] ... [--reinstall] | --remove PKG ... | unit enable|disable UNIT | rollback GEN | update   [--no-reboot]
                (as root: at once, with an alert and no signature)
  agentbox os status   (admin: the generations, how far behind the kernel is, what holds the OS, and the update policy)
  agentbox os health | mark-last-good   (agentbox-health.service: the check that reports to rootd; firstboot's own step)
  agentbox update FILE [--yes]   (as root, on the box: updates agentbox to the release in FILE, its agentbox-VERSION.tgz with the .minisig beside it. The box restarts to try it, and goes back by itself if that doesn't run well)
  agentbox update apply DIR [--yes]   (what that runs of the new release's own program)
  agentbox os service-state check ntfy|tailscale   (each one's unit before it starts: no while an update's trial owes its state a snapshot or a restore)
  agentbox osbuild fetch lists|upgrade|full|plan|debs --arch A [--reinstall] [-- WORDS...]   (an osbuild-fetch@ unit's command; --props: its properties)
  agentbox osbuild apply --gen gen-N | --rollback gen-N [--op ID] [--enable UNIT | --disable UNIT | --arm | --disarm | --commit | --settle | --fixgrub | --service-snapshots] ...   (an osbuild-apply@ unit's command: builds rootd's generation, and makes every write to /bootpart)
  agentbox maint   (agentbox-maint.service: maint.run as root, at 03:00)
  agentbox osbuild pull --arch A [--test-registry IP:PORT] -- REF | --archives   (an osbuild-pull@ unit's command; --props: its properties)
  agentbox osbuild image build-task --arch A --base sha256:HEX | build-workbench --closure HEX --base sha256:HEX   (an osbuild-image@ unit's command; --props: its properties)
  agentbox osbuild image install-debs   (the one step of a workbench image's build, in its container)
  agentbox model fetch|install|ready   (the local LLM's units: the pinned model's fetch, its root step, an instance's readiness wait)
  agentbox version
  agentbox status [--banner]   (admin, on the box: the release and registry digest rootd runs and the triage agent, and the OS lock, then the test hooks agentbox's units run with; --banner: only an OS change under way and those hooks, as the login banner shows them)
  agentbox reconcile   (agentbox-reconcile.service, on the box)
  agentbox fw load [-c] | check [--repair]   (as root on the box; fwcheck = fw check)
  agentbox auditd [--segment-bytes N] [--reserve-bytes N]   (agentbox-auditd.service, socket-activated)
  agentbox audit verify [--dir /var/lib/agentbox/audit]
  agentbox audit verify --heads FILE [--box DEST] [--ssh-config FILE | --dir DIR]   (on the laptop: the box's chain, over ssh, holds each head FILE saved for DEST)
  agentbox audit export   (admin, on the box: the audit segments as a tar, on stdout)
  agentbox audit denial [--dir /var/lib/agentbox/audit] ID   (as root on the box: the DENY records with denial id ID)
  agentbox audit who PND_ID|COMMIT   (admin, on the box: who made a remote write: agent, task, chain and signer, checked against the audit log)
  agentbox audit send --socket /run/agentbox-audit/<producer>.sock [--timeout 10s] JSON...   (a test producer)
  agentbox rootd [--element-timeout 10m] [--refill-interval 5m]   (agentbox-rootd.service, on the box)
  agentbox sockets check [--root /]   (the live box against the §2.1 socket inventory)
  agentbox attach --agent A [--cli claude|codex|bash] [--ack-control-changes DIGEST] [--ack-dependency-changes DIGEST] [-- ARGS...] | status [--agent A --changes] | rescan --agent A   (admin, on the box)
  agentbox attach login --agent A | logout --agent A   (admin, on the box; login reads the token of claude setup-token from stdin)
  agentbox egress allow [--agent A] HOST:PORT [--ack-secrets N]   (admin: an approver signs the grant on the laptop; no --agent: common.list)
  agentbox egress remove [--agent A] HOST:PORT | allow|remove --svc keys|git --entry HOST:PORT | list | refill   (admin, on the box)
  agentbox quota check   (admin: read qgroups/inconsistent now; fenced while a rescan repairs them)
  agentbox agent list | add --name N [--disk-bytes B] | remove --name N   (admin, on the box)
  agentbox accounts apply   (agentbox-accounts.service: rootd's ids table onto /etc, on the box)
  agentbox agentboxd [--gen-dir DIR]   (agentboxd.service: the task gate, on the box)
  agentbox gate list   (as root: the tasks agentboxd serves)
  agentbox gate call --socket /run/agentbox-gate/t/<task>/gate.sock JSON-RPC...   (a task-side client: prints each reply the in-task check passes, else BROKER_UNAVAILABLE{gate} and exits 1)
  agentbox task new --agent A [--cli claude|codex|opencode] [--asks N] [--deadline 2h] [--ack-secrets N] < prompt   (admin, on the box)
  agentbox task watch --task T   (admin, on the box: what the task's CLI prints while it runs, then what task result prints)
  agentbox task stop --task T | list   (admin, on the box)
  agentbox task show --task T [--json]   (admin, on the box: the task from rootd.db, its asks, denials and witness check, and the tasks it sent)
  agentbox task result --task T   (admin, on the box: what the task answered: what it sent back to its sender, and the end of what its CLI printed; exits 1 when it has no result)
  agentbox task undo --task T   (admin: the signed restore of the workspace to that task's start; an approver runs agentbox approve ID)
  agentbox snapshot list --agent A | remove --id SNAP   (admin, on the box: the snapshots of an agent's workspace, with the room that each one holds on its disk; remove frees it at once)
  agentbox taskrun   (the task container's PID 1)
  agentbox attachrun --session S [--login] -- CLI [ARGS...]   (an attach session container's PID 1)
  agentbox app-exec [--egress-listen ADDR] COMMAND   (an app container's entrypoint: the boundary check, then the image's command)
  agentbox app-shim --port P [--egress-listen ADDR --egress SOCK]   (an app pod's shim: the boundary check, then in.sock to the app's port, and its egress to the proxy's socket)
  agentbox secretscan --dir D   (rootd's workspace credential scan, in its no-network unit: a JSON report on stdout)
  agentbox depcheck --base DIR --snapshot DIR [--cache DIR]   (rootd's comparison of the installed packages of two snapshots, in its no-network unit: a JSON report on stdout)
  agentbox depcheck --history --base DIR --snapshot DIR [--cleared COMMIT,...]   (what only the git dirs of the second one hold, in the same unit: a JSON answer on stdout)
  agentbox devcontainer parse   (a devcontainer.json on stdin, in rootd's no-network unit: a JSON report on stdout)
  agentbox proxy   (agentbox-proxy.service: the tasks' CONNECT egress, on the box)
  agentbox keys   (agentbox-keys.service: the LLM broker, on the box)
  agentbox secret set --name anthropic-api-key|openai-api-key|github-token < value   (admin: secret.set; the value from stdin)
  agentbox broker-stub --svc proxy|keys|git   (test boxes: a broker stand-in for the restart gate)
  agentbox goprivate set --agent A --patterns 'corp.example/*,...'   (admin: go.private.set; "" clears)
  agentbox onfailure set --agent A [--cli claude|codex] | --off   (admin: onfailure.set, the agent whose tainted tasks triage each failed agentbox unit; --off: alerts only)
  agentbox app list | stop --agent A --app NAME | remove --agent A --app NAME   (admin: every app on the box; stop one now; the signed removal of one, an approver runs agentbox approve on the laptop)
  agentbox app base add REF | remove REF | list   (admin: the image bases an app build may start FROM, each <registry>/<repo>[:<tag>]@sha256:<hex>; add pulls and checks first)
  agentbox workbench plan --agent A --install PKG ... | rollback --agent A [--task-image]   (admin: packages added to an agent's image, signed as its own ask; or its tasks back on the image before that, or on the task image)
  agentbox workbench import AGENT PATH | setup AGENT [--ack-secrets N]   (admin: a devcontainer.json of the agent's workspace: shows what it maps to, and asks for its packages; setup then runs its commands, in a task that is tainted from its start)
  agentbox file revert ID   (admin: the signed write that puts back the file write ID replaced; an approver runs agentbox approve on the laptop)
  agentbox cache purge --agent A   (admin: cache.purge, empties the agent's Go module cache)
  agentbox budget show [--days N] [--all]   (admin: what each agent spent today, or on the last N UTC days, and the limits that aren't at their default, or all of them)
  agentbox budget set NAME=N ... | [--file budgets.toml] | --task ID --asks N   (admin: budget.set: single limits by name, each to a whole number or to default; the whole budgets.toml, default stdin; or a live task's ask budget)
  agentbox git [--max-push-bytes N]   (agentbox-git.service: local repos and the remote writes; budgets.toml caps the day's pushes)
  agentbox git-hook pre-receive   (the local repos' pre-receive hook)
  agentbox git-credential get   (agentbox-git's credential helper)
  agentbox remote set --id ID --agent A --project P --url https://github.com/O/R | list [--agent A]   (admin: remote.set)
  agentbox remote push-policy --id ID --policy allow|off   (admin: push.policy.set; allow waits for an approver's signature)
  agentbox repo import --agent A --repo R < BUNDLE   (admin: a branch of your own clone, as main of an agent's repo; an approver runs agentbox approve ID. On the laptop: git bundle create - refs/heads/main | ssh BOX agentbox repo import ...)
  agentbox repo export --agent A --repo R [--branch B] > FILE   (admin: that branch of an agent's repo, main without --branch, as a git bundle on stdout. On the laptop: ssh BOX agentbox repo export ... > R.bundle, then in your clone git fetch R.bundle B)
  agentbox workspace put --agent A [--replace] < TAR   (admin: files and folders into an agent's workspace, which then counts as tainted. On the laptop: tar cf - FILE... | ssh BOX agentbox workspace put --agent A)
  agentbox workspace get --agent A PATH > TAR   (admin: a file or a folder of an agent's workspace, . for all of it, as a tar archive on stdout. On the laptop: ssh BOX agentbox workspace get --agent A PATH | tar xf -)
  agentbox workspace show --agent A [PATH]   (admin: what a folder of an agent's workspace has, or the first 64 KiB of a text file)
  agentbox policy check [--file F]   (admin: the Cedar set in force and custom.cedar's problems; --file: F's, here, no daemon)
  agentbox policy set --file F   (admin: policy.set, F becomes custom.cedar, forbids only; --file /dev/null: Appendix D alone)
  agentbox procedural set --file F | show   (admin: procedural.set, F becomes the standing text that every task and session starts with; --file /dev/null: no text; show prints the text)
  agentbox taint review AGENT|SUBJECT [--ack-control-changes=DIGEST]   (admin: all that is tainted of an agent: what each of its branches holds, commit by commit, then what changed in its workspace since the last clear, control paths first; or only the subject workspace:… or ref:AGENT/PROJECT:refs/heads/BRANCH; then a pending clear for each, an approver runs agentbox approve on the laptop)
  agentbox memory review [--agent A] [--all]   (admin: the notes in shared memory that wait for a human; --agent: what that agent wrote; --all: every note, in every state)
  agentbox memory review --bound [--agent A] [--text]   (admin: the notes that the tasks of a tainted workspace left for later ones, until its next clear, by hash and size; --text: each with its text)
  agentbox memory review --id FACT [--release | --reject] | purge --id FACT   (admin: one note with its text; let agents read it, or take it from them for good; or delete it. A release and a purge wait for an approver's agentbox approve on the laptop)
  agentbox pending list | get --id ID [--json] | approve --id ID < SIG | deny --id ID [--strike K,... | --all]   (admin: the asks waiting for a human; SIG is an approver's ssh-keygen -Y sign over H; a batch's deny strikes its pages K, from 1, or all)
  agentbox op resolve --id ID --outcome executed|failed   (admin: op.resolve, settles an indeterminate write as you found it on the remote)
  agentbox approve [--box DEST] [--ssh-config FILE] [--key FILE] ID...   (on the laptop: fetches each op, checks and shows it, then signs its H; stops at the first that you don't sign)
  agentbox approver add --name N --pub LINE | remove --name N | list   (admin: the approver keys; add is signed by an approver, or at once as root)
  agentbox passkey register --name N | confirm --reg-id ID [--json] | list | revoke --id ID   (admin, on the box: an approver's phone passkeys)
  agentbox passkey confirm [--box DEST] [--ssh-config FILE] [--key FILE] REGID   (on the laptop: shows and signs a new passkey's confirmation)
  agentbox phone setup [--rotate-token] | status   (admin: the phone path through Tailscale serve; setup prints the phone's ntfy token)
  agentbox approvald   (agentbox-approvald.service: the phone's review page on 127.0.0.1:43100, from its .socket unit)
  agentbox ntfy phone --box B [--rotate-token] | phone-db [--rotate-token]   (phone setup's ntfy step, in the unit rootd starts)
  agentbox why [<CODE> | --errno <E>]   (in a task: recent denials, or fixed guidance; no gate call)
  agentbox mcp   (in a task: the MCP server the task's CLI runs, the registry's tools on stdio)
  agentbox ask wait <pnd id> [--max 600s]   (in a task: waits on an ask; exits 0 executed, 77 ended otherwise, 75 still open, 1 denied, 2 usage)
  agentbox bus wait <task id> [--max 600s] [--raise]   (in a task: waits on a task it sent; exits 0 completed, 77 ended otherwise or asks for input, 75 still open, 1 denied, 2 usage)
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	err := run(os.Args[1:])
	var code exitCode
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return
	case errors.As(err, &code):
		os.Exit(int(code))
	case errors.Is(err, errUsage):
		if err != errUsage { // a usage error of its own; the flag package prints its own and the usage
			fmt.Fprintln(os.Stderr, "agentbox:", printable(err.Error()))
		}
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "agentbox:", printable(err.Error()))
	os.Exit(exitStatus(err))
}

// exitStatus is 1, or rootd.ExitRefused for a rootd start refusal, which agentbox-rootd.service never restarts.
func exitStatus(err error) int {
	if errors.Is(err, rootd.ErrRefused) {
		return rootd.ExitRefused
	}
	return 1
}

// printable escapes every rune internal/escape escapes (C0, C1, bidi and other format controls, marks, variation
// selectors, default-ignorable code points, Hangul vowel and final jamo, and U+2800) but newline and tab as \uXXXX,
// which a JSON reply decodes back to the same string: a rootd reply or error can carry names a task chose, and they
// must not drive the admin's terminal, overstrike a neighbor or hide.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case escape.Passes(r) || r == '\n' || r == '\t':
			b.WriteRune(r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

var errUsage = errors.New("usage")

// parse rejects stray positional arguments: Go's flag package stops at the first one and silently drops every later flag.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected argument %q: every value needs a flag; quote values with spaces, e.g. --ssh-key \"$(cat key.pub)\"", fs.Name(), fs.Arg(0))
	}
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("missing command")
	}
	switch args[0] {
	case "seed":
		return cmdSeed(args[1:])
	case "password-hash":
		return cmdPasswordHash(args[1:])
	case "recovery":
		return cmdRecovery(args[1:])
	case "export":
		return cmdExport(args[1:])
	case "import":
		return cmdImport(args[1:])
	case "os":
		return cmdOS(args[1:])
	case "update":
		return cmdUpdate(args[1:])
	case "version":
		fmt.Println(version)
		return nil
	case "status":
		return cmdStatus(args[1:])
	case "reconcile":
		return cmdReconcile(args[1:])
	case "fw":
		return cmdFW(args[1:])
	case "fwcheck":
		return cmdFWCheck(args[1:])
	case "auditd":
		return cmdAuditd(args[1:])
	case "audit":
		return cmdAudit(args[1:])
	case "rootd":
		return cmdRootd(args[1:])
	case "osbuild":
		if len(args) > 1 && args[1] == "pull" { // an osbuild-pull@ unit's command (#173)
			return cmdOsbuildPull(args[1:])
		}
		if len(args) > 1 && args[1] == "image" { // an osbuild-image@ unit's (#757)
			return cmdOsbuildImage(args[1:])
		}
		if len(args) > 1 && args[1] == "apply" { // an osbuild-apply@ unit's (#29)
			return cmdOsbuildApply(args[2:])
		}
		return cmdOsbuild(args[1:]) // an osbuild-fetch@ unit's (#739)
	case "maint":
		return cmdMaint(args[1:])
	case "attach":
		return cmdAttach(args[1:])
	case "egress":
		return cmdEgress(args[1:])
	case "quota":
		if len(args) != 2 || args[1] != "check" {
			return errors.New("quota: expected check")
		}
		return adminCall(map[string]any{"op": "quota.check"}, "quota check")
	case "sockets":
		return cmdSockets(args[1:])
	case "agentboxd":
		return cmdAgentboxd(args[1:])
	case "gate":
		return cmdGate(args[1:])
	case "agent":
		return cmdAgent(args[1:])
	case "accounts":
		return cmdAccounts(args[1:])
	case "task":
		return cmdTask(args[1:])
	case "snapshot":
		return cmdSnapshot(args[1:])
	case "secretscan":
		return cmdSecretscan(args[1:])
	case "depcheck":
		return cmdDepcheck(args[1:])
	case "devcontainer":
		return cmdDevcontainer(args[1:])
	case "taskrun":
		return cmdTaskrun(args[1:])
	case "app-exec":
		return cmdAppExec(args[1:])
	case "app-shim":
		return cmdAppShim(args[1:])
	case "attachrun":
		return cmdAttachrun(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	case "keys":
		return cmdKeys(args[1:])
	case "secret":
		return cmdSecret(args[1:])
	case "broker-stub":
		return cmdBrokerStub(args[1:])
	case "goprivate":
		return cmdGoPrivate(args[1:])
	case "onfailure":
		return cmdOnfailure(args[1:])
	case "app":
		return cmdApp(args[1:])
	case "workbench":
		return cmdWorkbench(args[1:])
	case "file":
		return cmdFile(args[1:])
	case "model":
		return cmdModel(args[1:])
	case "cache":
		return cmdCache(args[1:])
	case "budget":
		return cmdBudget(args[1:])
	case "git":
		return cmdGit(args[1:])
	case "git-hook":
		return cmdGitHook(args[1:])
	case "git-credential":
		return cmdGitCredential(args[1:])
	case "remote":
		return cmdRemote(args[1:])
	case "repo":
		return cmdRepo(args[1:])
	case "workspace":
		return cmdWorkspace(args[1:])
	case "policy":
		return cmdPolicy(args[1:])
	case "procedural":
		return cmdProcedural(args[1:])
	case "taint":
		return cmdTaint(args[1:])
	case "memory":
		return cmdMemory(args[1:])
	case "pending":
		return cmdPending(args[1:])
	case "op":
		return cmdOp(args[1:])
	case "approve":
		return cmdApprove(args[1:])
	case "approver":
		return cmdApprover(args[1:])
	case "passkey":
		return cmdPasskey(args[1:])
	case "phone":
		return cmdPhone(args[1:])
	case "approvald":
		return cmdApprovald(args[1:])
	case "ntfy":
		return cmdNtfy(args[1:])
	case "why":
		return cmdWhy(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "ask":
		return cmdAsk(args[1:])
	case "bus":
		return cmdBus(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n%s", args[0], usage)
}

func cmdSeed(args []string) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	var c seed.Config
	var keys, sshFrom, consoles multi
	var hashFile, recPub, out, usb, arch string
	fs.StringVar(&c.Hostname, "hostname", "agentbox", "box hostname")
	fs.StringVar(&c.AdminUser, "admin", "boxadmin", "admin user name (installer-reserved names such as admin are refused)")
	fs.StringVar(&c.AdminPasswordHash, "password-hash", "", "hash of the admin password, as agentbox password-hash prints it (or yescrypt, or sha512-crypt with rounds=100000 or more); console and sudo only")
	fs.StringVar(&hashFile, "password-hash-file", "", "a file that holds that hash, instead of --password-hash: every program on this computer can read a command line")
	fs.Var(&keys, "ssh-key", "admin OpenSSH public key line (repeatable)")
	fs.Var(&sshFrom, "ssh-from", "prefix the firewall accepts SSH from, e.g. 192.168.1.0/24 (repeatable; default: "+strings.Join(fw.DefaultSSHFrom, ", ")+")")
	fs.StringVar(&c.DiskSerial, "disk-serial", "", "install disk udev ID_SERIAL; on the target run: udevadm info --query=property --property=ID_SERIAL --value /dev/DISK (lsblk SERIAL is the short form and never matches). Without it the installer asks on the PC's screen which disk to erase")
	fs.StringVar(&c.Boot, "boot", "", "uefi or bios (default uefi), only with --disk-serial: without it the installer finds the boot mode itself")
	fs.StringVar(&c.Encryption, "encryption", seed.EncTPM2Tang, "tpm2+tang (recommended), tpm2 (disk-removal only), none, or only without --disk-serial auto: tpm2 if the PC has a TPM 2.0, else none")
	fs.StringVar(&c.TangURL, "tang-url", "", "Tang server URL, http://<LAN IPv4>[:port] (tpm2+tang)")
	fs.StringVar(&c.TangThp, "tang-thp", "", "Tang signing-key thumbprint (tpm2+tang)")
	fs.StringVar(&recPub, "recovery-pub", "", "recovery.pub from `agentbox recovery keygen` (required unless --encryption=none)")
	fs.StringVar(&c.MinisignPubKey, "minisign-pubkey", "", "release signing public key. The laptop CLI of a published release takes that release if you give none of the three release flags")
	fs.StringVar(&c.ReleaseURL, "release-url", "", "https URL of the agentbox release tarball")
	fs.StringVar(&c.ReleaseSHA256, "release-sha256", "", "SHA-256 of that tarball (make release prints it): firstboot installs only this release")
	fs.BoolVar(&c.Dev, "dev", false, "QEMU VM only: also accept http://10.0.2.2:PORT release URLs (sha256 and minisign are still checked)")
	fs.StringVar(&out, "out", "", "output directory for user-data and meta-data")
	fs.StringVar(&usb, "usb", "", "also write the image for one USB stick here: Ubuntu's installer with this seed in it (needs xorriso). curl downloads the installer, about 3 GB, to the same directory, unless it is there already")
	fs.StringVar(&arch, "arch", "", "with --usb, the PC's CPU: amd64 (default) or arm64")
	fs.Var(&consoles, "console", "with --usb, a console for a PC with no screen, such as ttyS0; the installer asks on the last one (repeatable)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if out == "" {
		return errors.New("seed: --out is required")
	}
	if usb == "" && (arch != "" || consoles != nil) {
		return errors.New("seed: --arch and --console only apply with --usb")
	}
	own := c.ReleaseURL == "" && c.ReleaseSHA256 == "" && c.MinisignPubKey == ""
	if own {
		c.ReleaseURL, c.ReleaseSHA256, c.MinisignPubKey = releaseURL, releaseSHA256, releaseKey
	}
	if hashFile != "" {
		if c.AdminPasswordHash != "" {
			return errors.New("seed: --password-hash and --password-hash-file say the same thing: leave one out")
		}
		b, err := os.ReadFile(hashFile)
		if err != nil {
			return err
		}
		c.AdminPasswordHash = strings.TrimSpace(string(b))
	}
	c.SSHKeys, c.SSHFrom = keys, sshFrom
	if c.Boot == "" && c.DiskSerial != "" {
		c.Boot = "uefi"
	}
	if recPub != "" {
		b, err := os.ReadFile(recPub)
		if err != nil {
			return err
		}
		c.RecoveryPubPEM = b
	}
	if err := seed.WriteNoCloud(&c, out, time.Now()); err != nil {
		return err
	}
	fmt.Printf("wrote %s/user-data and %s/meta-data (0600: user-data holds the admin password hash, keep it private)\n", out, out)
	if own {
		fmt.Printf("release: agentbox %s, as this laptop CLI, from %s\n", version, releaseURL)
	}
	line, fp := c.Approver()
	typ, _, _ := strings.Cut(line, " ")
	fmt.Printf("approver #1: %s, %s %s (check that ssh-keygen -lf on that key's .pub file prints the same SHA256:)\n", c.AdminUser, typ, fp)
	if len(c.RecoveryPubPEM) > 0 { // the bytes just validated and embedded, never a second read of the file
		fmt.Printf("recovery.pub SHA-256: %x (check that it matches what recovery keygen printed)\n", sha256.Sum256(c.RecoveryPubPEM))
	}
	if usb != "" {
		if err := (seed.USB{Seed: out, Out: usb, Arch: cmp.Or(arch, "amd64"), Consoles: consoles}).Build(); err != nil {
			return err
		}
		fmt.Printf("wrote %s (0600: it holds the password hash too): copy it to a whole USB stick\n", usb)
	}
	if c.DiskSerial == "" {
		fmt.Println("no --disk-serial: the installer lists the PC's disks on its screen and erases the one whose serial number you type there")
	}
	if c.Encryption == seed.EncAuto {
		fmt.Fprintln(os.Stderr, "warning: --encryption=auto: a PC without a TPM 2.0 gets a disk that is NOT encrypted; its screen says so before you choose the disk")
	}
	if c.Encryption == seed.EncTPM2 || c.Encryption == seed.EncAuto {
		fmt.Fprintln(os.Stderr, "warning: tpm2 mode protects against disk removal only, not whole-machine theft (ARCHITECTURE.md §3.1)")
	}
	if c.Encryption == seed.EncNone {
		fmt.Fprintln(os.Stderr, "warning: --encryption=none: anyone who takes the disk can read everything on it")
	}
	return nil
}

// cmdReconcile is agentbox-reconcile.service (ARCHITECTURE.md §3.2): it re-applies the persistent control store to
// whichever generation booted, before every agentbox unit: ntfy's and Tailscale's state from before a trial (§3.3), the
// sshd drop-in that keeps agent forwarding off (§5.4),
// the disk reserve (§4.1), the owners of git/, state/ and memory/, the agent accounts from rootd's
// ids table (§4.1), the PAM login line that keeps task launches from running update-motd.d (Appendix C), the login
// banner, agentbox on PATH, the networkd drop-ins that record PREF64 (Appendix B check 2) and packaged ntfy (§2).
func cmdReconcile(args []string) (err error) {
	if err := parse(flag.NewFlagSet("reconcile", flag.ContinueOnError), args); err != nil {
		return err
	}
	if err := settleServices(); err != nil {
		return err
	}
	if err := sshd.Reconcile("/"); err != nil {
		return fmt.Errorf("sshd: %v", err)
	}
	end, err := quota.Override()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, end()) }()
	if err := quota.Ensure(); err != nil {
		return err
	}
	if err := ownStores(); err != nil {
		return err
	}
	if err := applyAccounts(false); err != nil {
		return err
	}
	// after the accounts: their subvolumes are back in 1/N or 2/0 by now (#209), and that can take minutes. Nothing comes
	// between the two: what is written outside 2/0 meanwhile takes the limit's slack (#1082)
	if err := quota.Refresh(); err != nil {
		return err
	}
	if err := quota.Verify(); err != nil {
		return err
	}
	if err := task.EnsureSkipMotd(task.PAMLogin); err != nil {
		return fmt.Errorf("%s: %v", task.PAMLogin, err)
	}
	if err := ensureBanner("/etc/update-motd.d"); err != nil { // the login banner's test hooks (#736)
		return fmt.Errorf("the login banner: %v", err)
	}
	ensurePath("/usr/local/bin/agentbox", task.Binary)
	ch, err := resolve.WritePref64DropIns(resolve.NetworkDirs)
	if err != nil {
		return fmt.Errorf("networkd PREF64 drop-ins: %v", err)
	}
	if ch {
		// the unit runs after networkd; a networkd that is not running reads the drop-ins when it starts. A reload
		// reconfigures only the links whose .network changed.
		if _, err := quota.Run("systemctl", "is-active", "-q", "systemd-networkd.service"); err == nil {
			if _, err := quota.Run("networkctl", "reload"); err != nil {
				return err
			}
		}
	}
	return setupNtfy()
}

// cmdPasswordHash is `agentbox password-hash`: the hash of the box's admin password, for seed --password-hash-file. bcrypt is the
// form that golang.org/x/crypto makes and Ubuntu's libxcrypt checks. At cost 12 a guess takes about 0.25 s, and so does a sudo.
func cmdPasswordHash(args []string) error {
	if err := parse(flag.NewFlagSet("password-hash", flag.ContinueOnError), args); err != nil {
		return err
	}
	p, err := newSecret("Password for the box's admin user")
	if err != nil {
		return fmt.Errorf("password-hash: %w", err)
	}
	if p == "" {
		return errors.New("password-hash: no password. Run it in your own terminal and type one")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(p), 12)
	if err != nil {
		return fmt.Errorf("password-hash: %w", err)
	}
	fmt.Printf("$2b%s\n", h[3:]) // Go says $2a, under which libxcrypt has an odd rule for bytes above 0x7f; $2b is the same hash without it
	return nil
}

func cmdRecovery(args []string) error {
	if len(args) == 0 {
		return errors.New("recovery: expected keygen or decrypt")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("recovery "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "keygen":
		out := fs.String("out", "", "directory for recovery.key (keep offline) and recovery.pub")
		bare := fs.Bool("no-passphrase", false, "whoever gets a copy of recovery.key can then open the disk")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("recovery keygen: --out is required")
		}
		passphrase := ""
		if !*bare {
			var err error
			if passphrase, err = newSecret("Passphrase for recovery.key, 8 characters or more"); err != nil {
				return fmt.Errorf("recovery keygen: %w", err)
			}
			if utf8.RuneCountInString(passphrase) < 8 {
				return errors.New("recovery keygen: need a passphrase of 8 characters or more. Run it in your own terminal and type one (--no-passphrase makes a key without one)")
			}
		}
		priv, pub, sum, err := recovery.GenerateKey(*out, passphrase)
		if err != nil {
			return err
		}
		how := "it"
		if passphrase != "" {
			how = "with its passphrase, which nobody can replace, it"
		}
		fmt.Printf("wrote %s (0600: keep it offline; %s unlocks the box's disk)\nwrote %s (pass to `agentbox seed --recovery-pub`)\n"+
			"recovery.pub SHA-256: %s (agentbox seed prints it again: check that they match)\n", priv, how, pub, sum)
		return nil
	case "decrypt":
		key := fs.String("key", "", "recovery.key")
		in := fs.String("in", "", "recovery.bin copied from /bootpart/agentbox/")
		out := fs.String("out", "", "- for standard output: groups of 8 on a terminal, the 48 digits alone into a pipe (cryptsetup --key-file -); or a new file (0600)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *key == "" || *in == "" || *out == "" {
			return errors.New("recovery decrypt: --key, --in and --out are required")
		}
		ct, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		privPEM, err := recoveryKey(*key)
		if err != nil {
			return err
		}
		pt, err := recovery.Decrypt(privPEM, ct)
		clear(privPEM) // shortcut: Go can't scrub the parsed key's big.Int limbs
		if err != nil {
			return err
		}
		if *out == "-" { // no file: rm does not remove the copies a backup or an APFS snapshot keeps
			fi, err := os.Stdout.Stat()
			tty := err == nil && fi.Mode()&os.ModeCharDevice != 0 // a terminal (or /dev/null), never a pipe or a file
			if err := writeKey(os.Stdout, pt, tty); err != nil || !tty {
				return err
			}
			fmt.Fprintln(os.Stderr, "type the 48 digits, without the spaces, at the box's disk passphrase prompt")
			return nil
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			clear(pt)
			return err
		}
		err = writeKey(f, pt, false)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(*out) // never leave a partial LUKS key behind
			return err
		}
		fmt.Printf("wrote %s: type its 48 digits at the box's disk passphrase prompt, or from rescue media run: cryptsetup open --key-file %s /dev/<root partition> croot\n"+
			"delete it after use: rm does not remove backup or snapshot copies, and --out - writes no file\n", *out, *out)
		return nil
	}
	return fmt.Errorf("recovery: unknown subcommand %q", args[0])
}

// recoveryKey reads recovery.key at path, and asks for its passphrase if it has one.
func recoveryKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return recovery.Unlock(b, func() (string, error) {
		s, _, err := secretLine("Passphrase for " + path + " (not shown): ")
		return s, err
	})
}

// writeKey writes the LUKS key pt to w, then zeroes it. On a terminal it prints groups of 8 for typing at the box's
// prompt. Anywhere else it writes the 48 digits alone: `cryptsetup open --key-file -` keeps every byte, a newline too.
func writeKey(w io.Writer, pt []byte, tty bool) error {
	defer clear(pt)
	if !tty {
		_, err := w.Write(pt)
		return err
	}
	g := make([]byte, 0, len(pt)+len(pt)/8+1)
	for i, c := range pt {
		if i > 0 && i%8 == 0 {
			g = append(g, ' ')
		}
		g = append(g, c)
	}
	_, err := w.Write(append(g, '\n'))
	clear(g[:cap(g)])
	return err
}
