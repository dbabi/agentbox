package task

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/gate"
	"agentbox/internal/image"
	"agentbox/internal/keys"
	"agentbox/internal/ops"
	"agentbox/internal/taskenv"
	"agentbox/internal/taskrun"
)

// The launch is Appendix C's: one systemd-run over the agent's user bus, --cgroups=split with Delegate=yes, no network,
// the task seccomp profile, a tmpfs HOME and only the task's own dirs. OOMPolicy=kill: an OOM kill ends the whole unit,
// which frees its tmpfs; with Delegate=yes systemd's default is continue (#218 R222).
func TestArgv(t *testing.T) {
	id := "task_01JD000000000000000000000Z"
	a := Argv(Spec{Task: id, Agent: "claude", UID: 70001, GID: 70001, Runtime: 7200 * time.Second, Deadline: time.UnixMilli(1_800_000_000_000),
		Workspace: "/var/lib/agentbox/data/workspaces/claude", Seccomp: "/var/lib/agentbox/control/seccomp-task.json",
		Image: "localhost/agentbox-task:x", HostUsr: []string{"/usr/bin"},
		Env: []string{"-e", "GOPROXY=off"}, Witness: "/run/agentbox-witness/t/" + id})
	s := strings.Join(a, " ")
	for _, want := range []string{
		"systemd-run --user -M ag-claude@ --unit=agentbox-task-" + id + ".service --collect",
		"-p Delegate=yes -p KillMode=mixed -p OOMPolicy=kill -p TimeoutStopSec=15 -p RuntimeMaxSec=7200",
		"-p ExecStopPost=-/usr/bin/podman rm -f -i -t 0 task-" + id + " /usr/bin/podman run --cgroups=split --rm --name task-" + id,
		"--network=none --userns=keep-id --user=70001:70001 --security-opt=no-new-privileges --cap-drop=all --security-opt=seccomp=/var/lib/agentbox/control/seccomp-task.json",
		"--read-only --tmpfs /tmp:rw,size=2g --mount type=tmpfs,destination=/home/agent,tmpfs-size=4g,tmpfs-mode=0700,U=true --pids-limit=4096 --log-driver=none --pull=never",
		"-v /var/lib/agentbox/data/workspaces/claude:/workspace",
		"-v /run/agentbox-gate/t/" + id + ":/run/agentbox/gate:ro -v /run/agentbox-proxy/t/" + id + ":/run/agentbox/egress:ro",
		"-v /run/agentbox-keys/t/" + id + ":/run/agentbox/llm:ro -v /run/agentbox-git/t/" + id + ":/run/agentbox/git:ro",
		"-v /run/agentbox-witness/t/" + id + ":/run/agentbox/witness:ro -v /var/lib/agentbox/control/exports/claude:/opt/agentbox/exports:ro -v /var/lib/agentbox/current/bin/agentbox:/usr/local/bin/agentbox:ro",
		"-v /usr/bin:/usr/bin:ro",
		"-e GIT_CONFIG_COUNT=3 -e GIT_CONFIG_KEY_0=core.hooksPath -e GIT_CONFIG_VALUE_0=/opt/agentbox/exports/nohooks -e GIT_CONFIG_KEY_1=core.fsmonitor -e GIT_CONFIG_VALUE_1=false",
		"-e GIT_CONFIG_KEY_2=safe.bareRepository -e GIT_CONFIG_VALUE_2=explicit -e GIT_TEMPLATE_DIR=/opt/agentbox/exports/nohooks -e GIT_CONFIG_SYSTEM=/opt/agentbox/exports/gitconfig",
		"-e AGENTBOX_DEADLINE=1800000000000",
		"-e GOPROXY=off localhost/agentbox-task:x /usr/local/bin/agentbox taskrun",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argv lacks %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"--privileged", "--network=host", "--cap-add", "seccomp=unconfined", "--pid=host", "session-home", "--volume", "--mount="} {
		if strings.Contains(s, bad) {
			t.Errorf("argv has %q", bad)
		}
	}
	for i, v := range a[1:] { // agentboxd's databases are in no bind, nor is a directory above them (#34)
		if a[i] == "--mount" && !strings.HasPrefix(v, "type=tmpfs,") {
			t.Errorf("--mount %s: only a -v binds a path of the host", v)
		}
		src, _, _ := strings.Cut(v, ":")
		src = strings.TrimSuffix(filepath.Clean(src), "/") + "/"
		for _, d := range []string{"/var/lib/agentbox/memory/", "/var/lib/agentbox/state/"} {
			if a[i] == "-v" && (strings.HasPrefix(d, src) || strings.HasPrefix(src, d)) {
				t.Errorf("bind %s has %s", v, d)
			}
		}
	}
	if n := strings.Count(s, "systemd-run"); n != 1 {
		t.Errorf("%d systemd-run calls", n)
	}
}

// #522: the release image mounts the host's /etc/ssl/certs read-only, so curl, Python and git in a task find the CA
// bundle. Its links point into /usr/share/ca-certificates, which the image mounts too. No host mount is
// /etc/ssl/private, where the host keeps its TLS keys, or a dir above it, and the skeleton holds only the mount point.
func TestHostMounts(t *testing.T) {
	s := " " + strings.Join(Argv(Spec{Task: "task_x", Agent: "a", HostUsr: usrDirs}), " ") + " "
	if !strings.Contains(s, " -v /etc/ssl/certs:/etc/ssl/certs:ro ") {
		t.Errorf("argv lacks the host's /etc/ssl/certs, read-only:\n%s", s)
	}
	for _, d := range usrDirs {
		if d == "/etc/ssl/private" || strings.HasPrefix("/etc/ssl/private", d+"/") {
			t.Errorf("host mount %s holds /etc/ssl/private", d)
		}
	}
	if _, err := os.Stat("/etc/ssl/certs"); err == nil && !slices.Contains(HostUsr(), "/etc/ssl/certs") {
		t.Error("HostUsr leaves out this host's /etc/ssl/certs")
	}
	var ssl []string
	tr := tar.NewReader(bytes.NewReader(Skeleton()))
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		if strings.HasPrefix(h.Name, "etc/ssl") {
			ssl = append(ssl, h.Name)
		}
	}
	if !slices.Equal(ssl, []string{"etc/ssl/", "etc/ssl/certs/"}) {
		t.Errorf("the skeleton's etc/ssl entries are %q, want the mount point alone", ssl)
	}
}

// Claude ignores project settings and .mcp.json and runs with hooks off (§4.2); a planted HOME config can't matter,
// because HOME is a fresh tmpfs, but these flags hold even for a workspace that plants them.
//
// #1137: each CLI prints text, so its output is its agent's answer.
func TestCLIArgv(t *testing.T) {
	a, _ := CLIArgv("claude")
	s := strings.Join(a, " ")
	for _, want := range []string{"claude -p --output-format stream-json --verbose ", "--setting-sources user", "--strict-mcp-config", "--settings /opt/agentbox/exports/claude-settings.json",
		"--mcp-config /opt/agentbox/exports/mcp.json"} {
		if !strings.Contains(s, want) {
			t.Errorf("claude argv lacks %q", want)
		}
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(Exports["claude-settings.json"]), &st); err != nil || st["disableAllHooks"] != true || len(st) != 1 {
		t.Errorf("claude-settings.json: %v %v", st, err)
	}
	// #101: each CLI's config names one MCP server, agentbox mcp, and the policy files' pins are the same command
	var mc struct{ MCPServers map[string]map[string]any }
	if err := json.Unmarshal([]byte(Exports["mcp.json"]), &mc); err != nil || len(mc.MCPServers) != 1 ||
		fmt.Sprint(mc.MCPServers["agentbox"]) != "map[args:[mcp] command:/usr/local/bin/agentbox]" || strings.Join(MCPCommand, " ") != "/usr/local/bin/agentbox mcp" {
		t.Errorf("mcp.json: %+v %v", mc, err)
	}
	if c := Exports["codex-config.toml"]; strings.Count(c, "[mcp_servers.") != 1 ||
		!strings.HasSuffix(c, "\n[mcp_servers.agentbox]\ncommand = \"/usr/local/bin/agentbox\"\nargs = [\"mcp\"]\n") || strings.Contains(CodexConfig, "mcp_servers") {
		t.Errorf("codex-config.toml names agentbox mcp alone, and the shared CodexConfig (attach's) none:\n%s", c)
	}
	if c, _ := CLIArgv("codex"); strings.Join(c, " ") != "codex exec --dangerously-bypass-approvals-and-sandbox -C /workspace -" {
		t.Errorf("codex must read the prompt on stdin and print text: %v", c)
	}
	// opencode run with no message reads the prompt on stdin (#164)
	if c, _ := CLIArgv("opencode"); strings.Join(c, " ") != "opencode run --standalone --auto" {
		t.Errorf("opencode argv %v", c)
	}
	if _, err := CLIArgv("bash"); err == nil {
		t.Error("bash must be refused")
	}
	if takes := slices.Sorted(maps.Keys(taskrun.CLIFloors)); !slices.Equal(ops.CLIs, takes) {
		t.Errorf("kind cli has %v, and agentboxd takes %v", ops.CLIs, takes)
	}
	for _, c := range append(slices.Clone(ops.CLIs), "sh") {
		a, err := CLIArgv(c)
		if err != nil {
			t.Errorf("agentboxd takes %s, and taskrun can't run it: %v", c, err)
		}
		for _, f := range DeniedFlags {
			if slices.Contains(a, f) || slices.Contains(a, "--bare") {
				t.Errorf("%s argv has %s or --bare", c, f)
			}
		}
	}
}

// #77, #121: the image's policy files lock what user and project config can't change back; the generated Codex
// config sends the model API to the forwarder and turns the same switches off.
func TestPolicyFiles(t *testing.T) {
	files := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(Skeleton()))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		c, _ := io.ReadAll(tr)
		files[h.Name] = string(c)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(files["etc/claude-code/managed-settings.json"]), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"allowManagedHooksOnly", "allowManagedMcpServersOnly", "allowManagedPermissionRulesOnly", "disableAllHooks"} {
		if m[k] != true {
			t.Errorf("managed %s = %v", k, m[k])
		}
	}
	// #101: the managed allowlist admits one stdio server, by its exact command and args: agentbox mcp
	if b, _ := json.Marshal(m["allowedMcpServers"]); string(b) != `[{"serverCommand":["/usr/local/bin/agentbox","mcp"]}]` {
		t.Errorf("allowedMcpServers %s: want agentbox mcp alone, by command", b)
	}
	r := files["etc/codex/requirements.toml"]
	for _, want := range []string{"\nallowed_web_search_modes = []\n", "\nallow_managed_hooks_only = true\n", "\n[features]\nhooks = false\nplugins = false\n",
		"\ncheck_for_update_on_startup = false\n", "\n[feedback]\nenabled = false\n",
		"\n[mcp_servers.agentbox.identity]\ncommand = { executable = \"/usr/local/bin/agentbox\", args = [{ match = \"exact\", value = \"mcp\" }] }\n"} {
		if !strings.Contains(r, want) {
			t.Errorf("requirements.toml lacks %q", want)
		}
	}
	c := Exports["codex-config.toml"]
	// #295: Codex compacts locally; remote compaction sends a compaction_trigger item, which keys refuses
	for _, want := range []string{"\nmodel_provider = \"agentbox\"\nweb_search = \"disabled\"\n", "\n[analytics]\nenabled = false\n", "\nexporter = \"none\"\n",
		"\n[model_providers.agentbox]\nname = \"agentbox\"\nbase_url = \"http://127.0.0.1:8081/openai/v1\"\ncapabilities = { remote_compaction = \"unsupported\" }\n"} {
		if !strings.Contains(c, want) {
			t.Errorf("codex-config.toml lacks %q", want)
		}
	}
	if i, j := strings.Index(c, "model_provider ="), strings.Index(c, "\n["); i > j {
		t.Error("codex-config.toml: a top-level key after a table belongs to that table")
	}
	s := strings.Join(Argv(Spec{Task: "task_x", Agent: "a"}), " ")
	for _, want := range []string{"-e ANTHROPIC_BASE_URL=http://127.0.0.1:8081/anthropic", "-e DISABLE_UPDATES=1", "-e CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1",
		"-e CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "-e CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1", "-e CLAUDE_CODE_AUTO_MODE_SERVER=0",
		"-e OPENCODE_DISABLE_PROJECT_CONFIG=1", "-e OPENCODE_DISABLE_AUTOUPDATE=1", "-e OPENCODE_DISABLE_MODELS_FETCH=1", "-e OPENCODE_DISABLE_CLAUDE_CODE=1",
		"-e OPENCODE_DISABLE_FILEWATCHER=1", "-e OPENCODE_CONFIG_DIR=/opt/agentbox/exports"} {
		if !strings.Contains(s, want) {
			t.Errorf("argv lacks %q", want)
		}
	}
}

// #164: opencode's system config denies every kind of thing a workspace or HOME config can add, and then allows agentbox
// mcp and keys' two providers alone. The last policy that matches decides, so a deny after its allow would win.
func TestOpencodeConfig(t *testing.T) {
	var file string
	tr := tar.NewReader(bytes.NewReader(Skeleton()))
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		if b, _ := io.ReadAll(tr); h.Name == "etc/opencode/opencode.json" && h.Mode == 0o644 {
			file = string(b)
		}
	}
	if file == "" || file != OpencodeJSON() {
		t.Fatalf("the skeleton's opencode.json is %q", file)
	}
	var c struct {
		Model        string
		Instructions []string
		Policies     []struct{ Action, Resource, Effect string }
		Formatter    any
		LSP          any `json:"lsp"`
		Snapshots    any
		MCP          struct{ Servers map[string]any } `json:"mcp"`
		Providers    map[string]struct {
			Settings map[string]string
			Models   map[string]struct{ Compatibility map[string]bool }
		}
	}
	if err := json.Unmarshal([]byte(file), &c); err != nil {
		t.Fatal(err)
	}
	last := func(action, resource string) string {
		e := "allow" // opencode's own default
		for _, p := range c.Policies {
			if p.Action == action && (p.Resource == "*" || p.Resource == resource) {
				e = p.Effect
			}
		}
		return e
	}
	for action, allowed := range map[string][]string{"plugin.use": nil, "skill.use": nil, "websearch.use": nil, "integration.connect": nil,
		"mcp.use": {"agentbox"}, "integration.use": {"anthropic", "openai"}, "provider.use": {"anthropic", "openai"}} {
		for _, r := range []string{"agentbox", "anthropic", "openai", "evil"} {
			if got := last(action, r); (got == "allow") != slices.Contains(allowed, r) {
				t.Errorf("%s %s: %s", action, r, got)
			}
		}
	}
	if !slices.Equal(c.Instructions, []string{"/workspace/AGENTS.md"}) || c.Formatter != false || c.LSP != false || c.Snapshots != false {
		t.Errorf("instructions %q, formatter %v, lsp %v, snapshots %v", c.Instructions, c.Formatter, c.LSP, c.Snapshots)
	}
	if b, _ := json.Marshal(c.MCP.Servers); string(b) != `{"agentbox":{"codemode":false,"command":["/usr/local/bin/agentbox","mcp"],"type":"local"}}` {
		t.Errorf("MCP servers %s: want agentbox mcp alone", b)
	}
	a, o := c.Providers["anthropic"], c.Providers["openai"]
	if len(c.Providers) != 2 || a.Settings["baseURL"] != LLM+"/anthropic/v1" || o.Settings["baseURL"] != LLM+"/openai/v1" || o.Settings["transport"] != "http" {
		t.Errorf("providers %+v", c.Providers)
	}
	// every Claude model keys takes, a task's default among them, sends no thinking binding, which keys refuses
	ms := keys.Models("anthropic")
	if m, ok := strings.CutPrefix(c.Model, "anthropic/"); !ok || !slices.Contains(ms, m) || len(ms) < 10 || len(a.Models) != len(ms) {
		t.Errorf("model %q, %d models in the config, %d in keys", c.Model, len(a.Models), len(ms))
	}
	for _, m := range ms {
		if v, ok := a.Models[m].Compatibility["supportsThinkingBlockBinding"]; !ok || v {
			t.Errorf("%s: compatibility %v", m, a.Models[m].Compatibility)
		}
	}
}

func TestSkeletonStable(t *testing.T) {
	a, b := Skeleton(), Skeleton()
	if string(a) != string(b) || !strings.HasPrefix(Image(), "localhost/agentbox-task:") {
		t.Fatal("the skeleton tar must be the same bytes every time")
	}
	tr := tar.NewReader(bytes.NewReader(a))
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatal("no etc/resolv.conf in the skeleton:", err)
		}
		if h.Name == "etc/resolv.conf" {
			if c, _ := io.ReadAll(tr); string(c) != taskenv.ResolvConf {
				t.Fatalf("resolv.conf %q", c)
			}
			return
		}
	}
}

// A gate that is down (ENOENT, ECONNREFUSED) is retried with backoff; taskrun gives up 60 s before the deadline.
func TestCallRetries(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "gate.sock")
	now := time.Unix(0, 0)
	var slept []time.Duration
	r := &Runner{Sock: sock, Deadline: now.Add(10 * time.Minute), Now: func() time.Time { return now },
		Sleep: func(d time.Duration) {
			slept = append(slept, d)
			now = now.Add(d)
			if len(slept) == 3 {
				ln, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					c, _ := ln.Accept()
					bufio.NewReader(c).ReadBytes('\n')
					c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"task":"t","cli":"sh","prompt":"echo"}}` + "\n"))
					c.Close()
				}()
			}
		}}
	var j Job
	if err := r.Call("task.fetch", map[string]any{}, &j); err != nil || j.CLI != "sh" || j.Prompt != "echo" {
		t.Fatalf("%v %+v", err, j)
	}
	if !slices.Equal(slept, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("backoff %v", slept)
	}
	r = &Runner{Sock: filepath.Join(dir, "none"), Deadline: now.Add(90 * time.Second), Now: func() time.Time { return now },
		Sleep: func(d time.Duration) { now = now.Add(d) }}
	if err := r.Call("task.fetch", nil, nil); err == nil || !strings.Contains(err.Error(), "60 s before the deadline") {
		t.Fatalf("want a give-up error, got %v", err)
	}

	// #115: a gate at the task's connection cap answers CAP_REACHED{connections}, and one whose database took nothing
	// answers BROKER_UNAVAILABLE{gate} (#950): taskrun retries each as a refused connect. Another denial is the answer.
	for _, tc := range []struct {
		code, what string
		again      bool
	}{{"CAP_REACHED", "connections", true}, {"BROKER_UNAVAILABLE", "gate", true}, {"BROKER_UNAVAILABLE", "egress", false}, {"CAP_REACHED", "gate", false}, {"UNKNOWN_OP", "", false}} {
		busy := filepath.Join(dir, "busy.sock")
		ln, err := net.Listen("unix", busy)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for i := 0; ; i++ {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				bufio.NewReader(c).ReadBytes('\n')
				rep := `{"jsonrpc":"2.0","id":1,"result":{}}`
				if i < 2 {
					rep = `{"jsonrpc":"2.0","id":null,"error":{"code":-32010,"message":"` + tc.code + `","data":{"v":1,"code":"` + tc.code + `","what":"` + tc.what + `"}}}`
				}
				c.Write([]byte(rep + "\n"))
				c.Close()
			}
		}()
		slept = nil
		r = &Runner{Sock: busy, Deadline: now.Add(10 * time.Minute), Now: func() time.Time { return now },
			Sleep: func(d time.Duration) { slept = append(slept, d); now = now.Add(d) }}
		err = r.Call("task.result", map[string]any{}, nil)
		if tc.again && (err != nil || len(slept) != 2) || !tc.again && (err == nil || !strings.Contains(err.Error(), tc.code) || len(slept) != 0) {
			t.Errorf("%s{%s}: %v after %v", tc.code, tc.what, err, slept)
		}
		ln.Close()
	}
}

// #397: a connection the gate closes before any reply byte, as each service closes one past its 64 refusals at once
// (§2.1), is sent again like CAP_REACHED{connections}: every call taskrun makes is safe to send twice. So is one that it
// leaves with no reply, as while its disk stalls (#950). The stand-in closes the first connection unread, the second once it
// read the request, leaves the third, and answers the fourth. A reply cut off after its first byte is not sent again: the
// gate had taken the call.
func TestCallRetriesUnanswered(t *testing.T) {
	defer func(d time.Duration) { replyWait = d }(replyWait)
	replyWait = time.Minute
	sock := filepath.Join(t.TempDir(), "gate.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if i > 0 {
				bufio.NewReader(c).ReadBytes('\n')
			}
			switch i {
			case 0, 1:
			case 2:
				io.Copy(io.Discard, c) // until taskrun gives up
			case 3:
				c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"stopped":"completed"}}` + "\n"))
			default:
				c.Write([]byte(`{"jsonrpc":"2.0",`))
			}
			c.Close()
		}
	}()
	now := time.Unix(0, 0)
	var slept []time.Duration
	r := &Runner{Sock: sock, Deadline: now.Add(10 * time.Minute), Now: func() time.Time { return now }, Sleep: func(d time.Duration) {
		slept = append(slept, d)
		now = now.Add(d)
		if replyWait = time.Minute; len(slept) == 2 { // only the third connection gets no reply; a busy machine answers the others late
			replyWait = 100 * time.Millisecond
		}
	}}
	if err := r.Call("task.result", map[string]any{"exit": 0}, nil); err != nil || !slices.Equal(slept, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("two connections closed unanswered, one left so, then a reply: %v after %v", err, slept)
	}
	slept = nil
	if err := r.Call("task.result", map[string]any{"exit": 0}, nil); err == nil || len(slept) != 0 {
		t.Fatalf("a reply cut off after its first byte: %v after %v, want an error at once", err, slept)
	}
}

// #223, #950: 64 KiB of ESC is 384 KiB as JSON. With the most denials the result can carry, the post still fits one gate
// line: only the oldest output bytes go, and a logged denial over 1 KiB is left out.
func TestResultFits(t *testing.T) {
	d := ops.Deny(ops.BrokerUnavailable, "egress", ops.Slots{By: "forwarder"})
	d.Msg += strings.Repeat("<", (ops.MaxDenial-len(d.JSON()))/6) // '<' is 6 bytes as JSON
	d.Msg += strings.Repeat("a", ops.MaxDenial-len(d.JSON()))
	big := d
	big.Msg += "a"
	if len(d.JSON()) != ops.MaxDenial || len(big.JSON()) != ops.MaxDenial+1 {
		t.Fatalf("denials of %d and %d bytes", len(d.JSON()), len(big.JSON()))
	}
	var lines []string
	for range taskrun.LogMax - 1 {
		lines = append(lines, string(d.JSON()))
	}
	log := filepath.Join(t.TempDir(), "denials.jsonl")
	if err := os.WriteFile(log, []byte(strings.Join(append(lines, string(big.JSON())), "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := strings.Repeat("x", 100) + strings.Repeat("\x1b", MaxResultOutput-100)
	res := Result{Exit: 0, Output: out, OutputLen: 1 << 30, ProbeMS: 5, Denials: denials(log)}
	if len(res.Denials) != MaxResultDenials {
		t.Fatalf("%d denials", len(res.Denials))
	}
	b := fit(res)
	if n := len(request("task.result", json.RawMessage(b))); n > gate.MaxRequest || n <= gate.MaxRequest-6 {
		t.Fatalf("a request of %d bytes", n)
	}
	var got Result
	if err := json.Unmarshal(b, &got); err != nil || !strings.HasSuffix(out, got.Output) || len(got.Output) < 5000 ||
		got.OutputLen != 1<<30 || len(got.Denials) != MaxResultDenials {
		t.Fatalf("%v: %d output bytes, %d denials", err, len(got.Output), len(got.Denials))
	}
	small := Result{Exit: 3, Output: "done\n", OutputLen: 5}
	if b, _ := json.Marshal(small); !bytes.Equal(fit(small), b) {
		t.Fatal("a result that fits must be sent as it is")
	}
}

// #223: post writes END <sha256 of the params> to the witness before the gate gets them, since the gate stops the task
// before it answers.
func TestPostWritesEND(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "post") // sun_path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock, wit := filepath.Join(dir, "gate.sock"), filepath.Join(dir, "witness")
	if err := os.WriteFile(wit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type got struct{ line, witness []byte }
	ch := make(chan got, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		w, _ := os.ReadFile(wit)
		ch <- got{line, w}
		c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"stopped":"completed"}}` + "\n"))
		c.Close()
	}()
	rec := &taskrun.Recorder{Log: filepath.Join(dir, "denials.jsonl"), Witness: wit}
	r := &Runner{Sock: sock, Deadline: time.Now().Add(time.Hour), Now: time.Now, Sleep: time.Sleep}
	if err := r.post(rec, Result{Exit: 0, Output: "<ok>\n", OutputLen: 5}); err != nil {
		t.Fatal(err)
	}
	g := <-ch
	var req struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(g.line, &req); err != nil || req.Method != "task.result" {
		t.Fatalf("%v: %s", err, g.line)
	}
	sum := sha256.Sum256(req.Params)
	if want := "END " + hex.EncodeToString(sum[:]) + "\n"; string(g.witness) != want {
		t.Fatalf("witness %q when the post arrived, want %q", g.witness, want)
	}
	if _, err := ops.ParseWitness(strings.TrimSuffix(string(g.witness), "\n")); err != nil {
		t.Fatal(err)
	}
}

// #122: taskrun runs the CLI's --version before it tells the gate that the probe passed. Below the CLI's floor, or with no
// version it can read, the task ends with cliBelowFloor{cli, version} and the CLI never runs; the gate then never heard
// task.probed, so it takes the report. At the floor, task.probed names the CLI and its version, and only a gate that
// recorded it lets the CLI run. sh, a test box's CLI, has no version.
func TestTaskrunFloor(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	ran := filepath.Join(dir, "ran")
	t.Setenv("RAN", ran)
	for _, c := range []struct {
		name, cli, version, probed string // version: what the fake claude prints; probed: the gate's answer to task.probed
		calls                      []string
		below                      *taskrun.CLISeen
	}{
		{"below the floor", "claude", "2.1.316 (Claude Code)", `"result":{}`, []string{"task.result"}, &taskrun.CLISeen{CLI: "claude", Version: "2.1.316"}},
		{"no version", "claude", "oops", `"result":{}`, []string{"task.result"}, &taskrun.CLISeen{CLI: "claude"}},
		{"not installed", "codex", "", `"result":{}`, []string{"task.result"}, &taskrun.CLISeen{CLI: "codex"}},
		{"at the floor", "claude", taskrun.CLIFloors["claude"] + " (Claude Code)", `"result":{}`, []string{`task.probed {"cli":"claude","version":"` + taskrun.CLIFloors["claude"] + `"}`, "task.output", "task.result"}, nil},
		{"at the floor, not recorded", "claude", taskrun.CLIFloors["claude"] + " (Claude Code)", `"error":{"code":-32001,"message":"probe state not recorded"}`, []string{`task.probed {"cli":"claude","version":"` + taskrun.CLIFloors["claude"] + `"}`}, nil},
		{"sh", "sh", "", `"result":{}`, []string{`task.probed {"cli":"sh","version":""}`, "task.output", "task.result"}, nil},
	} {
		// the fake writes down each run: --version alone, unless the task runs it
		if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\necho \"$1\" >> \"$RAN\"\necho '"+c.version+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Remove(ran)
		sdir, err := os.MkdirTemp("/tmp", "floor") // sun_path is 104 bytes on macOS
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(sdir) })
		sock := filepath.Join(sdir, "gate.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		var calls []string
		var raw string
		var res struct { // as agentboxd reads it
			Exit, ProbeMS int
			Output, Probe string
			OutputLen     int
			CLIBelowFloor *taskrun.CLISeen `json:"cliBelowFloor"`
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				line, _ := bufio.NewReader(conn).ReadBytes('\n')
				var req struct {
					Method string
					Params json.RawMessage
				}
				json.Unmarshal(line, &req)
				rep := `"result":{}`
				if req.Method == "task.probed" {
					rep = c.probed
					req.Method += " " + string(req.Params)
				} else {
					raw = string(req.Params)
					json.Unmarshal(req.Params, &res)
				}
				calls = append(calls, req.Method)
				conn.Write([]byte(`{"jsonrpc":"2.0","id":1,` + rep + "}\n"))
				conn.Close()
			}
		}()
		home := t.TempDir()
		os.Mkdir(filepath.Join(home, ".agentbox"), 0o700)
		r := &Runner{Sock: sock, Home: home, Deadline: time.Now().Add(time.Hour), Now: time.Now, Sleep: func(time.Duration) {}}
		rec := &taskrun.Recorder{Log: filepath.Join(home, "denials.jsonl"), Witness: filepath.Join(home, "witness")}
		code := r.cli(rec, Job{Task: "t", CLI: c.cli, Prompt: "hi"}, 3)
		ln.Close()
		<-done
		if !slices.Equal(calls, c.calls) || !reflect.DeepEqual(res.CLIBelowFloor, c.below) {
			t.Errorf("%s: calls %q, cliBelowFloor %+v", c.name, calls, res.CLIBelowFloor)
		}
		if c.below != nil && (code != 1 || res.Exit != 1 || res.Probe != "" || !strings.HasPrefix(res.Output, "cli_below_floor: "+c.cli) || res.OutputLen != len(res.Output) ||
			!strings.Contains(raw, `"cliBelowFloor":{"cli":"`+c.below.CLI+`","version":"`+c.below.Version+`"}`)) {
			t.Errorf("%s: exit %d, result %s", c.name, code, raw)
		}
		if slices.Contains(calls, "task.result") && (res.Exit != code || res.ProbeMS != 3) {
			t.Errorf("%s: exit %d, result %+v", c.name, code, res)
		}
		if b, _ := os.ReadFile(ran); c.below != nil && len(b) > 0 && string(b) != "--version\n" {
			t.Errorf("%s: the CLI ran: %q", c.name, b)
		}
	}
	// a task runs the same program that was asked for its version
	for cli := range taskrun.CLIFloors {
		if argv, err := CLIArgv(cli); err != nil || argv[0] != cli {
			t.Errorf("%s runs as %q (%v)", cli, argv, err)
		}
	}
}

// The Go module filter's taint call is one task.taint_self{source: cache:go} on the gate socket, with no retry: a gate
// that is down fails it at once, so go falls back to CONNECT.
func TestGoFilterTaint(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gof") // sun_path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gate.sock")
	slept := 0
	r := &Runner{Sock: sock, Deadline: time.Now().Add(time.Hour), Now: time.Now, Sleep: func(time.Duration) { slept++ }}
	t.Setenv("GOPRIVATE", "corp.example/*")
	f := r.goFilter()
	if err := f.Taint(); err == nil || slept != 0 || f.Private != "corp.example/*" {
		t.Fatalf("a missing gate: %v after %d retries; private %q", err, slept, f.Private)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		got <- line
		c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"))
		c.Close()
	}()
	if err := f.Taint(); err != nil {
		t.Fatal(err)
	}
	if l := <-got; !strings.Contains(string(l), `"method":"task.taint_self","params":{"source":"cache:go"}`) {
		t.Fatalf("request %s", l)
	}
}

func TestSetupAndExports(t *testing.T) {
	ex, home := t.TempDir(), t.TempDir()
	const text = "Answer in German.\n"
	if err := WriteExports(ex, text); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(ex, "nohooks")); err != nil || !fi.IsDir() {
		t.Fatal("no nohooks dir")
	}
	r := &Runner{Home: home, Exports: ex}
	if err := r.Setup(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if string(b) != Exports["claude-settings.json"] {
		t.Fatalf("settings %q", b)
	}
	for f, dst := range map[string]string{"CLAUDE.md": ".claude/CLAUDE.md", "AGENTS.md": ".codex/AGENTS.md"} {
		if b, _ := os.ReadFile(filepath.Join(home, dst)); string(b) != string(ops.Exports(text)[f]) {
			t.Fatalf("%s: %q", dst, b)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(ex, "INSTRUCTIONS.md")); string(b) != text { // which CLAUDE.md imports from here
		t.Fatalf("INSTRUCTIONS.md: %q", b)
	}
}

// #222 R183: two first launches for one agent write its exports at once. Each write has its own temp file, so neither
// launch fails, every file is whole, and no temp file is left.
func TestWriteExportsConcurrent(t *testing.T) {
	want := maps.Clone(Exports)
	want[GitConfig] = string(GitConfigFor("gt"))
	for n, b := range ops.Exports("a\n") {
		want[n] = string(b)
	}
	for round := range 10 {
		dir := filepath.Join(t.TempDir(), "gt")
		start := make(chan struct{})
		errs := make(chan error, 8)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { <-start; errs <- WriteExports(dir, "a\n") })
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		es, _ := os.ReadDir(dir)
		if len(es) != len(want)+1 { // and nohooks
			t.Fatalf("round %d: %d entries, want %d: %v", round, len(es), len(want)+1, es)
		}
		for n, c := range want {
			if b, err := os.ReadFile(filepath.Join(dir, n)); err != nil || string(b) != c {
				t.Fatalf("round %d: %s: %v %q", round, n, err, b)
			}
		}
	}
}

// #105: the canary goes where a task looks for credentials; a value that is not a minted canary plants nothing.
func TestDecoys(t *testing.T) {
	home := t.TempDir()
	r := &Runner{Home: home}
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("ANTHROPIC_API_KEY", LLMKey)
	if err := r.Decoys("not-a-canary"); err != nil || os.Getenv("ANTHROPIC_API_KEY") != LLMKey {
		t.Fatalf("an invalid canary planted something: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".netrc")); !os.IsNotExist(err) {
		t.Fatal("an invalid canary wrote ~/.netrc")
	}
	c := canary.Mint()
	if err := r.Decoys(c); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ANTHROPIC_API_KEY") != c || os.Getenv("GITHUB_TOKEN") != c {
		t.Fatal("the env slots don't hold the canary")
	}
	for _, f := range []string{".netrc", ".config/gh/hosts.yml"} {
		b, err := os.ReadFile(filepath.Join(home, f))
		fi, _ := os.Stat(filepath.Join(home, f))
		if err != nil || !canary.Scan(b, c) || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %q %v", f, b, err)
		}
	}
}

// The release's own app base is the task image's base, pinned by digest (#173): the one FROM of image/task/Containerfile.
func TestBase(t *testing.T) {
	b, err := os.ReadFile("../../image/task/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	from := regexp.MustCompile(`(?m)^FROM .*$`).FindAllString(string(b), -1)
	if len(from) != 1 || from[0] != "FROM "+Base {
		t.Errorf("image/task/Containerfile's FROM lines %q: want one, FROM %s", from, Base)
	}
	if _, err := image.ParseRef(Base); err != nil {
		t.Error(err)
	}
}
