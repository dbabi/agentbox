// Package task is the per-task container (ARCHITECTURE.md §4.2, Appendix C): the launch argv rootd runs, the task
// image, the generated CLI configs it mounts, and taskrun, the container's PID 1.
package task

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/keys"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/taskenv"
)

// Paths on the box.
const (
	ControlDir  = "/var/lib/agentbox/control"
	ExportsDir  = ControlDir + "/exports" // <agent>/: the generated CLI configs, mounted read-only
	Release     = "/var/lib/agentbox/current"
	Binary      = Release + "/bin/agentbox"
	Podman      = "/usr/bin/podman"
	ImageFile   = Release + "/image/task.oci.tar" // install.sh copies the box's ArchiveName here
	ReleaseSums = Release + "/SHA256SUMS"         // the signed release's sha256 of every file in its tarball
	StopTimeout = 15 * time.Second                // TimeoutStopSec: SIGTERM to SIGKILL
)

// Base is the task image's base, image/task/Containerfile's FROM: the release's own app base, which a box with no
// control/apps/bases.list starts with and apps.base.remove keeps (#173).
const Base = "docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db"

// Svcs are the services with a per-task socket dir, and where the container sees each one (Appendix C).
var Svcs = []struct{ Name, Mount string }{
	{"gate", "/run/agentbox/gate"}, {"proxy", "/run/agentbox/egress"}, {"keys", "/run/agentbox/llm"}, {"git", "/run/agentbox/git"},
}

// SvcUser is the service user that owns each per-task dir and binds its socket (§2.1).
var SvcUser = map[string]string{"gate": "agentbox", "proxy": "agentbox-proxy", "keys": "agentbox-keys", "git": "agentbox-git"}

// SockDir is /run/agentbox-<svc>/t/<task>, which rootd creates and the service binds <svc>.sock in.
func SockDir(svc, task string) string { return "/run/agentbox-" + svc + "/t/" + task }

// Unit is the transient user unit, and Container the container, of task.
func Unit(task string) string      { return "agentbox-task-" + task + ".service" }
func Container(task string) string { return "task-" + task }

// CgroupDir is the unit's cgroup under the agent's user manager, relative to the cgroup2 root.
func CgroupDir(uid uint32, task string) string {
	return UnitCgroup(strconv.FormatUint(uint64(uid), 10), Unit(task))
}

// UnitCgroup is the cgroup of unit, a unit systemd-run --user starts in the user manager of the decimal uid (a task's,
// an attach session's), relative to the cgroup2 root.
func UnitCgroup(uid, unit string) string {
	return "user.slice/user-" + uid + ".slice/user@" + uid + ".service/app.slice/" + unit
}

// Spec is everything the launch argv is built from: typed values only, nothing interpolated from agent input.
type Spec struct {
	Task, Agent string // already validated: ids.Is("task", Task), an existing account
	UID, GID    uint32 // the agent's; --user, so an image USER never applies (#109)
	Runtime     time.Duration
	Deadline    time.Time
	Workspace   string
	Seccomp     string
	Image       string   // the config digest of the image this box built (rootd's task_images), or the stub's name
	HostUsr     []string // the host dirs the stub image mounts read-only (HostUsr); none with a real image
	Env         []string // the task env's podman args (taskenv.ForAgent)
	Witness     string   // the task's witness dir, mounted read-only at /run/agentbox/witness
}

// Argv is rootd's one launch per task (Appendix C): one systemd-run over the agent's user bus, which opens the task's
// one login session. --cgroups=split with Delegate=yes keeps conmon and the payload inside the unit, so unit stop,
// RuntimeMaxSec and cgroup.kill reach every process of the task. So does an OOM kill, with OOMPolicy=kill
// (memory.oom.group; Delegate=yes makes the default continue), and the whole task's end frees its tmpfs (#218).
func Argv(s Spec) []string {
	sec := int64(s.Runtime / time.Second)
	if sec < 1 {
		sec = 1
	}
	a := []string{"systemd-run", "--user", "-M", "ag-" + s.Agent + "@", "--unit=" + Unit(s.Task), "--collect", "--quiet",
		"-p", "Delegate=yes", "-p", "KillMode=mixed", "-p", "OOMPolicy=kill", "-p", "TimeoutStopSec=" + strconv.Itoa(int(StopTimeout/time.Second)),
		"-p", "RuntimeMaxSec=" + strconv.FormatInt(sec, 10),
		"-p", "ExecStopPost=-" + Podman + " rm -f -i -t 0 " + Container(s.Task),
		Podman, "run", "--cgroups=split", "--rm", "--name", Container(s.Task), "--network=none", "--userns=keep-id",
		"--user=" + strconv.FormatUint(uint64(s.UID), 10) + ":" + strconv.FormatUint(uint64(s.GID), 10),
		"--security-opt=no-new-privileges", "--cap-drop=all", "--security-opt=seccomp=" + s.Seccomp,
		"--read-only", "--tmpfs", "/tmp:rw,size=2g", "--mount", "type=tmpfs,destination=/home/agent,tmpfs-size=4g,tmpfs-mode=0700,U=true",
		"--pids-limit=4096", "--log-driver=none", "--pull=never", // the image is in the agent's podman, or the task fails (#757)
		"-v", s.Workspace + ":/workspace"}
	for _, v := range Svcs {
		a = append(a, "-v", SockDir(v.Name, s.Task)+":"+v.Mount+":ro")
	}
	a = append(a, "-v", s.Witness+":/run/agentbox/witness:ro",
		"-v", filepath.Join(ExportsDir, s.Agent)+":/opt/agentbox/exports:ro", "-v", Binary+":/usr/local/bin/agentbox:ro")
	for _, m := range s.HostUsr {
		a = append(a, "-v", m+":"+m+":ro")
	}
	a = append(a, "-e", "HOME=/home/agent", "-e", "CODEX_HOME=/home/agent/.codex", "-e", "ANTHROPIC_BASE_URL="+LLM+"/anthropic",
		"-e", "ANTHROPIC_API_KEY="+LLMKey)
	for _, e := range slices.Concat(ClaudeQuiet, ClaudeKeys, OpencodeQuiet) {
		a = append(a, "-e", e)
	}
	a = append(a, "-e", "AGENTBOX_DEADLINE="+strconv.FormatInt(s.Deadline.UnixMilli(), 10),
		"-e", "GIT_CONFIG_COUNT=3", "-e", "GIT_CONFIG_KEY_0=core.hooksPath", "-e", "GIT_CONFIG_VALUE_0=/opt/agentbox/exports/nohooks",
		"-e", "GIT_CONFIG_KEY_1=core.fsmonitor", "-e", "GIT_CONFIG_VALUE_1=false",
		"-e", "GIT_CONFIG_KEY_2=safe.bareRepository", "-e", "GIT_CONFIG_VALUE_2=explicit",
		"-e", "GIT_TEMPLATE_DIR=/opt/agentbox/exports/nohooks", // else each clone has 14 example hooks, all control paths (#165)
		"-e", GitSystem)
	return append(append(a, s.Env...), s.Image, "/usr/local/bin/agentbox", "taskrun")
}

// GitConfig is the export that gives git the email of an agent's commits, and GitSystem the variable that has git read it in
// place of /etc/gitconfig, in a task and in an attach session (#1135). Git takes the name from the comment of the agent's user,
// but finds no email by itself there, and refuses to commit. A system setting is the weakest that git knows: the repo's own
// wins, and so does the agent's. GIT_AUTHOR_EMAIL would win over the repo's, and EMAIL, which git reads too, would change what
// a project finds in its own .env file.
const (
	GitConfig = "gitconfig"
	GitSystem = "GIT_CONFIG_SYSTEM=/opt/agentbox/exports/" + GitConfig
)

// GitConfigFor is GitConfig for agent. The image's own file comes last, so what it sets still counts: a workbench can add
// git-lfs, whose package writes there. The form of the address is that of the box's own merges (git.Ident).
func GitConfigFor(agent string) []byte {
	return []byte("# generated by agentbox\n[user]\n\temail = " + agent + "@localhost\n[include]\n\tpath = /etc/gitconfig\n")
}

// LLM is the in-task LLM forwarder (taskrun.Channels), and LLMKey the placeholder key the CLIs send it: the keys
// broker swaps in the real one (§4.3).
const (
	LLM    = "http://127.0.0.1:8081"
	LLMKey = "agentbox-placeholder"
)

// ClaudeQuiet turns off Claude Code's update, telemetry and marketplace traffic (#121; code.claude.com/docs/en/env-vars):
// the first var doesn't cover the official marketplace auto-install, and DISABLE_UPDATES also blocks `claude update`.
var ClaudeQuiet = []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_UPDATES=1", "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1"}

// ClaudeKeys keeps a task's Claude Code requests inside the keys broker's closed schema (#18;
// code.claude.com/docs/en/llm-gateway-protocol): no pre-release betas and the body fields they pair with
// (context_management, the beta tool fields, output_config.format and task_budget), and no safeguards field, which
// auto mode's server-side review adds. Tasks run with --dangerously-skip-permissions, never auto mode, so that review
// has nothing to do in them. Attach sessions reach their model through keys too (#90), so they get them as well.
var ClaudeKeys = []string{"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1", "CLAUDE_CODE_AUTO_MODE_SERVER=0"}

// MCPCommand is the task's one MCP server, agentbox mcp from the release binary's mount (Argv): the generated configs
// start it and the policy files admit it alone (#101).
var MCPCommand = []string{"/usr/local/bin/agentbox", "mcp"}

// ClaudeManaged is Claude Code's managed settings, /etc/claude-code/managed-settings.json in the task image (attach
// binds a superset there). Nothing in user, project or --settings files overrides a managed key
// (code.claude.com/docs/en/settings), so a claude run without the task flags still loads no hook, MCP server,
// permission rule or marketplace from the workspace. No managed-mcp.json: with one, Claude exits on --strict-mcp-config
// and --mcp-config (code.claude.com/docs/en/managed-mcp); the managed allowlist admits only a stdio server whose
// command and args are exactly MCPCommand, so a server a workspace or agent names, agentbox among them, starts nothing.
// WebSearch runs on the model provider's side, outside the proxy, like Codex's web_search.
var ClaudeManaged = map[string]any{
	"allowManagedHooksOnly":           true,
	"allowManagedMcpServersOnly":      true,
	"allowManagedPermissionRulesOnly": true,
	"allowedMcpServers":               []any{map[string]any{"serverCommand": MCPCommand}},
	"disableAllHooks":                 true,
	"permissions":                     map[string]any{"deny": []string{"WebSearch"}},
	"strictKnownMarketplaces":         []string{},
}

// ClaudeManagedJSON is ClaudeManaged as the file holds it.
func ClaudeManagedJSON() string {
	b, _ := json.MarshalIndent(ClaudeManaged, "", "  ")
	return string(b) + "\n"
}

// CodexRequirements is /etc/codex/requirements.toml in the task image, which user, project and -c config can't
// override (learn.chatgpt.com/docs/config-file/config-reference.md): only web_search "disabled", no hooks even with
// --dangerously-bypass-hook-trust (learn.chatgpt.com/docs/hooks), no plugins (their startup sync fetches github.com and
// chatgpt.com), no update check and no /feedback. Its MCP allowlist enables only a server named agentbox whose command
// and args are exactly MCPCommand: Codex 0.171 disables every other configured server, a -c mcp_servers.<name> one too.
const CodexRequirements = `# agentbox task image (ARCHITECTURE.md §4.2): admin-enforced, above every Codex config layer
allowed_web_search_modes = []
allow_managed_hooks_only = true
check_for_update_on_startup = false

[features]
hooks = false
plugins = false

[feedback]
enabled = false

[mcp_servers.agentbox.identity]
command = { executable = "/usr/local/bin/agentbox", args = [{ match = "exact", value = "mcp" }] }
`

// OpencodeQuiet leaves opencode its system config alone (OpencodeJSON): no config from the workspace, no update, no model
// list from the network and nothing of Claude Code's (#164; opencode.ai/docs/config). The exports take the place of its
// config dir in HOME: a task can't write there, and the one file opencode reads in them is agentbox's AGENTS.md (§8).
// No file watcher either: a task's config can't change, and 2.6.6's waits without end, before the first model request,
// once the agent's uid has no inotify instance left.
var OpencodeQuiet = []string{"OPENCODE_DISABLE_PROJECT_CONFIG=1", "OPENCODE_DISABLE_AUTOUPDATE=1", "OPENCODE_DISABLE_MODELS_FETCH=1",
	"OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_FILEWATCHER=1", "OPENCODE_CONFIG_DIR=/opt/agentbox/exports"}

// OpencodeJSON is opencode's system config, /etc/opencode/opencode.json in the task image. From 2.2.3 on it outranks user
// and project config, and its policies stop a denied plugin, MCP server or skill before anything of it is installed,
// started or read (opencode.ai/docs/policies). The last policy that matches decides. A provider needs an allow of its
// integration's too.
//
// No policy covers these, so they are settings: a formatter or language server runs a program of the workspace's or one
// from the network, and AGENTS.md is named here since OpencodeQuiet turns off the search that finds it. The rest keeps a
// task's requests inside keys' closed schema (#18): no thinking block binding, whose beta keys refuses, and HTTP, as
// OpenAI's models get a WebSocket by default. No title request and no snapshots: nobody sees the one or undoes with the
// others, which copy each file that changes into HOME, and so into memory.
func OpencodeJSON() string {
	var policies []any
	for _, p := range []string{"deny plugin.use *", "deny mcp.use *", "allow mcp.use agentbox", "deny skill.use *", "deny websearch.use *",
		"deny integration.connect *", "deny integration.use *", "allow integration.use anthropic", "allow integration.use openai",
		"deny provider.use *", "allow provider.use anthropic", "allow provider.use openai"} {
		f := strings.Fields(p)
		policies = append(policies, map[string]string{"effect": f[0], "action": f[1], "resource": f[2]})
	}
	claude := map[string]any{}
	for _, m := range keys.Models("anthropic") {
		claude[m] = map[string]any{"compatibility": map[string]any{"supportsThinkingBlockBinding": false}}
	}
	b, _ := json.MarshalIndent(map[string]any{
		"$schema":      "https://opencode.ai/config.json",
		"model":        "anthropic/claude-opus-5-5", // Claude Code's in a task
		"instructions": []string{"/workspace/AGENTS.md"},
		"policies":     policies,
		"mcp": map[string]any{"servers": map[string]any{ // codemode false: the model gets the tools themselves
			"agentbox": map[string]any{"type": "local", "command": MCPCommand, "codemode": false}}},
		"providers": map[string]any{
			"anthropic": map[string]any{"settings": map[string]any{"baseURL": LLM + "/anthropic/v1"}, "models": claude},
			"openai":    map[string]any{"settings": map[string]any{"baseURL": LLM + "/openai/v1", "apiKey": LLMKey, "transport": "http"}},
		},
		"agents":    map[string]any{"title": map[string]any{"disabled": true}},
		"formatter": false,
		"lsp":       false,
		"share":     "disabled",
		"snapshots": false,
		"update":    "disable",
	}, "", "  ")
	return string(b) + "\n"
}

// CodexQuiet is the top of every generated Codex config, task and attach: the same switches, plus no analytics and
// no OpenTelemetry export (#121).
const CodexQuiet = `web_search = "disabled"
check_for_update_on_startup = false

[features]
hooks = false
plugins = false

[analytics]
enabled = false

[feedback]
enabled = false

[otel]
exporter = "none"
metrics_exporter = "none"
trace_exporter = "none"
`

// CodexConfig is the generated Codex config of tasks and attach sessions (#90), after its comment line: CodexQuiet, and
// the model API through the LLM forwarder to keys. Codex compacts a long conversation itself (§6.3, #295): remote
// compaction sends a compaction_trigger item and replays the vendor's encrypted compaction item, which keys refuses.
// Codex 0.171 already compacts locally for a provider it doesn't know; the pin keeps a later Codex there.
const CodexConfig = "model_provider = \"agentbox\"\n" + CodexQuiet +
	"\n[model_providers.agentbox]\nname = \"agentbox\"\nbase_url = \"" + LLM + "/openai/v1\"\ncapabilities = { remote_compaction = \"unsupported\" }\n"

// Exports are the generated CLI configs (§4.2 "Inside the container"), by file name under ExportsDir/<agent>.
// disableAllHooks stops project, local and skill frontmatter hooks; the CLI flags in CLIArgv ignore project settings
// and .mcp.json. Each CLI's one MCP server is agentbox mcp (MCPCommand); attach's configs name none.
var Exports = map[string]string{
	"claude-settings.json": "{\n  \"disableAllHooks\": true\n}\n",
	"mcp.json":             "{\n  \"mcpServers\": {\n    \"agentbox\": {\"command\": \"/usr/local/bin/agentbox\", \"args\": [\"mcp\"]}\n  }\n}\n",
	"codex-config.toml": "# generated by agentbox: no [projects] trust entries, one MCP server: agentbox mcp\n" + CodexConfig +
		"\n[mcp_servers.agentbox]\ncommand = \"/usr/local/bin/agentbox\"\nargs = [\"mcp\"]\n",
}

// WriteExports makes dir, which is ExportsDir/<agent>, hold exactly Exports, GitConfig, the generated instruction files with
// the standing text in them (ops.Exports, §8) and the empty nohooks dir, root-owned and world-readable.
func WriteExports(dir, text string) error {
	if err := os.MkdirAll(filepath.Join(dir, "nohooks"), 0o755); err != nil {
		return err
	}
	for _, d := range []string{filepath.Dir(dir), dir, filepath.Join(dir, "nohooks")} {
		if err := os.Chmod(d, 0o755); err != nil { // rootd runs with umask 0077, and the agent uid must read these
			return err
		}
	}
	all := maps.Clone(Exports)
	all[GitConfig] = string(GitConfigFor(filepath.Base(dir)))
	for n, b := range ops.Exports(text) {
		all[n] = string(b)
	}
	for n, c := range all {
		if b, err := os.ReadFile(filepath.Join(dir, n)); err == nil && string(b) == c {
			continue
		}
		// its own temp file: two first launches for one agent write here at once (#222)
		if err := gens.WriteAtomic(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// usrDirs are the host /usr dirs the stub image mounts read-only, when the host has them, and the /etc paths that
// programs from them read. /etc/ssl/certs holds the CA bundle and the hashed links into /usr/share/ca-certificates
// that curl, Python and git verify servers with (#522); /etc/ssl/private, the host's TLS keys, stays out.
var usrDirs = []string{"/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share",
	"/etc/alternatives", "/etc/ld.so.cache", "/etc/ssl/certs"}

// HostUsr is the part of usrDirs that exists on this host.
//
// shortcut: test boxes whose suites predate the box-built image (#757) run a root skeleton plus the host's /usr,
// read-only (AGENTBOX_TEST_NO_IMAGE_BUILD=1); with #970 they run the real image, and this and Skeleton go.
func HostUsr() []string {
	var out []string
	for _, d := range usrDirs {
		if _, err := os.Stat(d); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// Skeleton is the stub image's root file system as a tar, the same bytes on every box.
func Skeleton() []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := func(n string, mode int64) {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: n + "/", Mode: mode, ModTime: mt})
	}
	link := func(n, to string) {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: n, Linkname: to, Mode: 0o777, ModTime: mt})
	}
	file := func(n, c string) {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: 0o644, Size: int64(len(c)), ModTime: mt})
		tw.Write([]byte(c))
	}
	for _, d := range []string{"dev", "etc", "etc/alternatives", "etc/claude-code", "etc/codex", "etc/opencode", "etc/ssl", "etc/ssl/certs", "home", "home/agent", "opt", "opt/agentbox", "opt/agentbox/exports",
		"proc", "root", "run", "sys", "usr", "usr/bin", "usr/lib", "usr/lib64", "usr/libexec", "usr/local", "usr/local/bin", "usr/sbin",
		"usr/share", "var", "workspace"} {
		dir(d, 0o755)
	}
	dir("tmp", 0o1777)
	dir("var/tmp", 0o1777)
	link("bin", "usr/bin")
	link("sbin", "usr/sbin")
	link("lib", "usr/lib")
	link("lib64", "usr/lib64")
	file("etc/ld.so.cache", "")
	file("usr/local/bin/agentbox", "")
	file("etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
	file("etc/group", "root:x:0:\nnogroup:x:65534:\n")
	file("etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
	file("etc/resolv.conf", taskenv.ResolvConf) // podman leaves it as it is under --network=none
	file("etc/claude-code/managed-settings.json", ClaudeManagedJSON())
	file("etc/codex/requirements.toml", CodexRequirements)
	file("etc/opencode/opencode.json", OpencodeJSON())

	tw.Close()
	return b.Bytes()
}

// Archive is the task image as the release ships it for arch: the skeleton as its one layer, in an OCI archive that
// rootd checks (internal/image) before podman loads it (#102).
func Archive(arch string) []byte {
	return image.Build([][]byte{Skeleton()}, image.Config{Architecture: arch, OS: "linux"}, Image())
}

// ArchiveName is Archive(arch)'s path in the release tarball and its SHA256SUMS.
func ArchiveName(arch string) string { return "image/linux-" + arch + "/task.oci.tar" }

// Image is the stub image's name: its tag is the skeleton's hash, so a box loads it once per skeleton change.
func Image() string {
	h := sha256.Sum256(Skeleton())
	return "localhost/agentbox-task:" + hex.EncodeToString(h[:6])
}

// DeniedFlags are CLI flags no task or attach argv may carry: each makes Codex run hooks or project config the policy
// files turn off.
var DeniedFlags = []string{"--dangerously-bypass-hook-trust", "--trust"}

// CLIArgv is the agent CLI taskrun runs, with the prompt on its stdin (§4.2). "sh" runs the prompt as a POSIX sh
// script: a devcontainer's commands (agentbox workbench setup, #132). A task new gets it only on a test box
// (AGENTBOX_TEST_CLI=sh).
//
// Claude runs without --bare: bare mode skips CLAUDE.md, so INSTRUCTIONS.md would not reach the model, and limits the
// tools to Bash, Read and Edit, which --tools can't widen. hack/cli-gate.sh checks the instructions canary and the tool
// list against each pinned Claude Code, in case a release makes bare the -p default (#120). opencode's --standalone gives
// the run a server of its own, on 127.0.0.1 in the task, and --auto approves its tool calls, as the others' flags do.
// What each prints to stdout is its agent's answer and nothing else (#1137). Codex and opencode write their steps, and why a run
// failed, to stderr (run). Claude Code does that in none of its forms, so it prints events, which have both (#1143).
func CLIArgv(cli string) ([]string, error) {
	switch cli {
	case "claude":
		return []string{"claude", "-p", "--output-format", eventForm, "--verbose", "--dangerously-skip-permissions", "--setting-sources", "user",
			"--strict-mcp-config", "--settings", "/opt/agentbox/exports/claude-settings.json", "--mcp-config", "/opt/agentbox/exports/mcp.json"}, nil
	case "codex":
		return []string{"codex", "exec", "--dangerously-bypass-approvals-and-sandbox", "-C", "/workspace", "-"}, nil
	case "opencode":
		return []string{"opencode", "run", "--standalone", "--auto"}, nil
	case "sh":
		return []string{"/bin/sh", "-s"}, nil
	}
	return nil, fmt.Errorf("unknown CLI %q", cli)
}
