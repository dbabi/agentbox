package hack

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// refusal is one gate check that the box refuses a command, with stand-ins (stub) for what the check calls. The i-th
// refused command prints what the box prints and exits $Ri; want holds the status each exits with on the box.
type refusal struct {
	title, stub string
	files       map[string]string
	want        []int
}

// runRefusals runs each check under dash, as the gate's check() runs it, after the script's own helpers (the shell
// functions it names): it must pass with every refused command at its status, and fail when any one of them exits 0,
// though it still prints its refusal. The checks' /tmp files go in the case's dir ($G).
func runRefusals(t *testing.T, script, vars string, helpers []string, rs []refusal) {
	t.Helper()
	def, call := gateChecks(t, script)
	src, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	tmp := regexp.MustCompile(`([^a-z])/tmp/`)
	fns := ""
	for _, h := range helpers {
		m := regexp.MustCompile(`(?ms)^` + h + `\(\) \{.*?\}( #[^\n]*)?$`).Find(src)
		if m == nil {
			t.Fatalf("%s() not found in %s", h, script)
		}
		fns += tmp.ReplaceAllString(string(m), "${1}$$G/") + "\n"
	}
	var cases []gateCase
	for _, r := range rs {
		check := tmp.ReplaceAllString(call(r.title), "${1}$$G/")
		for flip := -1; flip < len(r.want); flip++ {
			st, name := "", strings.TrimSpace(r.title)+": refused"
			for i, w := range r.want {
				if i == flip {
					w, name = 0, fmt.Sprintf("%s: refused command %d exits 0", strings.TrimSpace(r.title), i)
				}
				st += fmt.Sprintf("R%d=%d ", i, w)
			}
			cases = append(cases, gateCase{name, r.files, st + "\n" + fns + r.stub, check, flip < 0})
		}
	}
	runGateCases(t, def, vars, cases)
}

// ack and ackDeps are the digests as a refusal prints them.
var ack, ackDeps = "--ack-control-changes=" + strings.Repeat("a", 64), "--ack-dependency-changes=" + strings.Repeat("b", 64)

// changed is rootd's refusal for changed control paths, naming paths (each quoted already).
func changed(paths string) string {
	return "agentbox: attach: refused: workspace or session-home control paths changed since the last accepted state: " + paths +
		"; review them, then attach with " + ack
}

// changedBoth is the one for changed packages too (#453), each as rootd names it.
func changedBoth(paths, packages string) string {
	return strings.Replace(changed(paths), "; review them, then", "; high-risk dependency changes since the last accepted state: "+packages+
		"; review them (agentbox taint review at shows what changed in the packages since the last clear), then", 1) + " " + ackDeps
}

// TestGateRefusalStatus runs the refusal checks of the CLI, attach and tasks gates with stand-ins (#216). Each check
// used to throw the refused command's status away (`! cmd >out; cat out; grep ...`), so it passed on the message alone:
// a command that printed its refusal and exited 0, or did what it should have refused, passed too.
func TestGateRefusalStatus(t *testing.T) {
	sec := `ab() { echo '{"error":"credentials in the workspace: notes/creds.txt:2 (github-pat)","ok":false,"reason":"secrets_in_workspace"}'; return $R0; }`
	t.Run("cli-gate", func(t *testing.T) {
		runRefusals(t, "cli-gate.sh", "B=ab", []string{"acks"}, []refusal{
			{"#77 attach refuses --dangerously-bypass-hook-trust", `attach() { case $* in
  *--ack-control-changes=*) echo "agentbox: attach: refused: --dangerously-bypass-hook-trust is not allowed in an attach"; return $R1 ;; esac
  echo '` + changed(`".codex/hooks.json"`) + `'; return $R0; }`, nil, []int{1, 1}},
			{"#164 attach refuses --cli opencode", `attach() { echo 'agentbox: attach: refused: unknown cli "opencode" (claude, codex or bash)'; return $R0; }`, nil, []int{1}},
			{"  ... the next attach is refused, naming each", `attach() { echo '` + changedBoth(`".vscode/tasks.json", "bare.git/config", "bin/evil.pth", "common/config", `+
				`"env/bin/python", "env/pyvenv.cfg", "pyvenv.cfg", "sub/.git/config"`, `"env" 3.14 => /usr/bin (new code), "." => /usr/bin (new version, changed code)`) + `'; return $R0; }`, nil, []int{1}},
		})
	})
	t.Run("attach-gate", func(t *testing.T) {
		status := `ab() { echo '{"blocks":[],"ok":true}'; }; `
		list := func(paths string) string { return status + `attach() { echo '` + changed(paths) + `'; return $R0; }` }
		acked := map[string]string{"gate-a0": changed(`".mcp.json"`), "gate-l1": ack, "gate-p1": ack, "gate-i1": ack, "gate-h0": ack + " " + ackDeps, "gate-l-in": "exit\n"}
		docs := `"docs/1.md", "docs/2.md", "docs/3.md", "docs/4.md", "docs/5.md", "docs/6.md", "docs/7.md", "docs/8.md"`
		// one attach with the ack runs a clean session; the next, with none, is refused
		again := `as() { "$@"; }; typed() { cat "$1"; }; attach() { case $* in *--ack-control-changes=*) cat >/dev/null
    echo "[agentbox] session ended; token scan: clean, tasks may start; session exited 0"; return 0 ;; esac
  echo '` + changed(`"%s"`) + `'; return $R0; }`
		spent := func(dir string) string {
			return `work() { :; }; peak() { :; }; cpu() { echo 0; }; ab() { echo "agentbox: attach: refused: control paths: \"` + dir + `\" takes most of the work of one control-path check, which reads and follows at most 8 GiB in all: ` +
				`take out what it doesn't need, or delete it, from a shell on the box, also while the agent's tasks are blocked: sudo -u ag-big rm -rf -- '/big/` + dir + `' (if it says permission denied, run it with gnuchmod -R u+rwX in place of rm -rf first), then attach again"; return $R0; }`
		}
		runRefusals(t, "attach-gate.sh", "B=ab H=$G W=$G BW=/big OTOK=gate-oauth-out", []string{"digest", "deps", "way", "spent"}, []refusal{
			{"attach is refused while workspace control paths changed", list(`".claude/settings.json", ".git/config", ".git/hooks/pre-commit", ".mcp.json"`), nil, []int{1}},
			{"  ... with a digest of the list; a change made after the refusal makes that digest fail", `as() { "$@"; }; attach() { case $* in
  *--ack-control-changes=*) echo 'agentbox: attach: refused: workspace or session-home control paths changed since the last accepted state: ".envrc", ".mcp.json"; the --ack-control-changes digest does not match this list; review them, then attach with --ack-control-changes=` + strings.Repeat("b", 64) + `'; return $R0 ;;
  *--ack-control-changes) echo "flag needs an argument: -ack-control-changes"; return $R1 ;; esac; }`, acked, []int{1, 2}},
			{"  ... the next attach is refused naming only what the session changed", `attach() { echo '` + changed(`"/home/agent/.agents/skills/gate/SKILL.md", `+
				`"/home/agent/.bash_profile", "/home/agent/.bashrc", "/home/agent/.claude/CLAUDE.md", "/home/agent/.claude/skills/gate/SKILL.md", "/home/agent/.profile", "AGENTS.md"`) +
				`'; return $R0; }`, nil, []int{1}},
			{"  ... and task.start refuses a task for its workspace", `ab() { echo '{"error":"an attach of this agent is live","ok":false,"reason":"attach_blocked"}'; return $R0; }`, nil, []int{1}},
			{"  ... with auditd stopped, --ack-restart is refused", `systemctl() { :; }; ab() { echo '{"blocked":true,"error":"audit: the INTENT was not ACKed, the block stays: auditd is down","ok":false}'; return $R0; }`,
				map[string]string{"gate-blocked.sh": "exit 0\n"}, []int{1}},
			{"  ... rescan keeps the block while it is a link", `mkdir -p $G/.claude && : > $G/.claude/c2.json
ab() { [ -e $H/.claude/.credentials.json ] && { echo '{"blocked":false,"ok":true}'; return 0; }
  echo '{"blocked":true,"hits":[".claude/.credentials.json is a symlink"],"ok":true}'; return $R0; }`, nil, []int{1}},
			{"  ... a clean rescan keeps the block until --ack-restart", `ab() { case $* in *--ack-restart*) echo '{"blocked":false,"ok":true}'; return 0 ;; esac
  echo '{"blocked":true,"error":"rootd restarted since that attach: check the workspace, then attach rescan --ack-restart","ok":true}'; return $R0; }`, nil, []int{1}},
			{"#199 a .git link into session-home refuses the attach", `attach() { echo 'agentbox: attach: refused: control paths: "gl/.git" leads into session-home'; return $R0; }`, nil, []int{1}},
			{"#201 so does a relative gitdir:", `attach() { echo 'agentbox: attach: refused: control paths: "gl/.git" names "../../home/agent/g", a git dir in session-home'; return $R0; }`, nil, []int{1}},
			{"  ... and the attach lists both configs", list(`".git/refs/evil/config", "gd2/config"`), nil, []int{1}},
			{"  ... a .git file over git's 1 MiB limit refuses the attach", `attach() { echo 'agentbox: attach: refused: control paths: "gp/.git" can'"'"'t be read in full, so what it includes is not known'; return $R0; }`, nil, []int{1}},
			{"#202 #210 a CLAUDE.md link, its target", list(`"AGENTS.override.md", "CLAUDE.local.md", "CLAUDE.md", "docs/guide.md", "docs/style.md"`), nil, []int{1}},
			{"  ... once acked, an edit to the imported file alone", "mkdir -p $G/docs\n" + fmt.Sprintf(again, "docs/style.md"), acked, []int{1}},
			{"#921 a CLAUDE.md with imports", list(`"CLAUDE.md", ` + docs), nil, []int{1}},
			{"  ... once acked, edits to those files alone", "mkdir -p $G/docs\n" + fmt.Sprintf(again, strings.Trim(docs, `"`)), acked, []int{1}},
			{"  ... and the attach lists .git/config and both included files", list(`".git/config", "inc/a.cfg", "inc/b.cfg"`), nil, []int{1}},
			{"  ... once acked, an edit to the nested included file alone", "mkdir -p $G/inc\n" + fmt.Sprintf(again, "inc/b.cfg"), acked, []int{1}},
			{"hostile workspace: attach is refused naming the .claude link", status + `attach() { echo '` + changedBoth(`".claude", "CLAUDE.md", "sub/.mcp.json"`,
				`"go.sum" (over 16 MiB), "package-lock.json" (not a regular file)`) + `'; return $R0; }`, nil, []int{1}},
			{"  ... with both acks, the session-home credential file linked outside refuses the attach", status +
				`attach() { case "$*" in *"` + ack + ` ` + ackDeps + `"*) ;; *) echo "attach got $*"; return 0 ;; esac; echo "agentbox: attach: refused: /home/agent/.claude/.credentials.json can't be read: it is a symlink"; return $R0; }`, acked, []int{1}},
			{"#920 10,000 names of one text of 64 MiB", spent(".claude/rules"), nil, []int{1}},
			{"#920 20,000 links that each lead through 40 more", spent("l"), nil, []int{1}},
			{"#210: past 50 changed paths the refusal names the first 50", `attach() { echo 'agentbox: attach: refused: workspace or session-home control paths changed since the last accepted state: "/home/agent/.claude/rules/r1.md", ... 1 more; agentbox attach status --agent at --changes lists all 51, with the digest for --ack-control-changes'; return $R0; }
ab() { printf '{"changes":['; for i in $(seq 51); do printf '"/home/agent/.claude/rules/r%d.md",' $i; done; echo '""],"digest":"` + strings.Repeat("c", 64) + `","ok":true}'; }`, nil, []int{1}},
		})
	})
	t.Run("tasks-gate", func(t *testing.T) {
		helpers := []string{"qfenced", "unfenced", "nofence", "newt"} // nofence runs each call once: no stand-in prints a fence
		runRefusals(t, "tasks-gate.sh", "B=ab W=$G W2=$G Q=$G T=task_01X GHT=ghp_one GHT2=ghp_two", helpers, []refusal{
			{"  ... one byte more: the CLI refuses it", `ab() { echo "agentbox: task new: the prompt on stdin is over 64512 bytes as JSON, where a newline or quote counts 2 bytes and another control byte 6" >&2; return $R0; }`,
				map[string]string{"tg-big1": "x\n"}, []int{1}},
			{"  ... and undo of the pruned task now says so", `ab() { echo '{"error":"task_01X: its start snapshot was pruned","ok":false}'; return $R0; }`, nil, []int{1}},
			{"  ... a nested subvolume made on the host", `pod() { :; }; ab() { echo '{"error":"NESTED_SUBVOLUME: tg-nested","ok":false,"reason":"snapshot_failed"}'; return $R0; }`,
				map[string]string{"tg-p": "true\n"}, []int{1}},
			{"#205: a workspace file sharing extents outside 1/N", `pod() { :; }; qfenced() { :; }; btrfs() { printf '     Total   Exclusive  Set shared  Filename\n  1048576         0     1048576  tg-shared\n'; }
ab() { echo '{"denial":{"code":"BUSY","rule":"floor.quota_fence"},"ok":false,"reason":"quota_fence"}'; return $R0; }`,
				map[string]string{"tg-p": "true\n", "inconsistent": "0\n"}, []int{1}},
			{"  ... a planted GitHub token blocks its first task", "journalctl() { :; }; " + sec, map[string]string{"tg-p": "true\n"}, []int{1}},
			{"  ... --ack-secrets 2 (not the count) is refused", `wait_end() { :; }; field() { echo completed; }; : > $G/gs.ran
ab() { case $* in *"--ack-secrets 2"*) echo '{"ok":false,"reason":"secrets_ack_mismatch"}'; return $R0 ;; esac; echo '{"ok":true,"task":"task_01Y"}'; }`,
				map[string]string{"tg-p": "true\n"}, []int{1}},
			{"  ... a different token at that file and line", `ab() { case $1 in egress) echo '{"ok":true}'; return 0 ;; esac
  echo '{"error":"credentials in the workspace: notes/creds.txt:2 (github-pat)","ok":false,"reason":"secrets_in_workspace"}'; return $R0; }`,
				map[string]string{"tg-p": "true\n"}, []int{1}},
			{"  ... a token only in a file name blocks the next task", `journalctl() { :; }; ab() { echo '{"error":"credentials in the workspace: notes/(a name holding a github-pat):1 (github-pat)","ok":false,"reason":"secrets_in_workspace"}'; return $R0; }`,
				map[string]string{"tg-p": "true\n"}, []int{1}},
		})
	})
}
