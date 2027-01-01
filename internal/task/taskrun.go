package task

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/taskenv"
	"agentbox/internal/taskrun"
	"agentbox/internal/taskrun/gomodfilter"
)

// GateSock is the task's gate socket inside the container.
const GateSock = "/run/agentbox/gate/gate.sock"

// MaxResultOutput is how much of what the CLI printed the result carries: the tail, where a CLI gives its answer. fit cuts
// it further, as the post is one gate line.
const MaxResultOutput = 64 << 10

// maxErrors is how much of the CLI's stderr can be a part of that (run).
const maxErrors = 8 << 10

// maxHeld is how much the file of the CLI's stdout holds, and that of its stderr: the newest 50 MB. HOME, where they are,
// is memory.
const maxHeld = 50_000_000

// color is a terminal's escape for a color or a font.
var color = regexp.MustCompile("\x1b\\[[0-9;]*m")

// MaxResultDenials is how many logged denials the result carries (§4.2 Inside the container, step 5).
const MaxResultDenials = ops.MaxReported

// Job is the task.fetch reply: what agentboxd dispatched, and the task's canary (#105).
type Job struct {
	Task   string `json:"task"`
	CLI    string `json:"cli"`
	Prompt string `json:"prompt"`
	Canary string `json:"canary,omitempty"`
}

// Result is the task.result post. Probe names the isolation check that failed (taskrun.ProbeChecks), if one did, and
// CLIBelowFloor the CLI that taskrun did not run, as its version is below its floor or can't be read (#122).
// Denials are the newest logged ones: the task's own report, since task code can write the log.
type Result struct {
	Exit          int              `json:"exit"`
	Output        string           `json:"output"`
	OutputLen     int64            `json:"outputLen"`
	Probe         string           `json:"probe,omitempty"`
	ProbeMS       int64            `json:"probeMs"`
	CLIBelowFloor *taskrun.CLISeen `json:"cliBelowFloor,omitempty"`
	Denials       []ops.Denial     `json:"denials,omitempty"`
}

// Runner is taskrun's environment; tests replace the socket and the clock.
type Runner struct {
	Sock     string
	Home     string
	Exports  string
	Work     string // the CLI's working directory
	Deadline time.Time
	Sleep    func(time.Duration)
	Now      func() time.Time
}

// Call sends one JSON-RPC request on the gate socket and decodes the result into out. Every call retries on ECONNREFUSED
// and ENOENT with capped backoff (1 s to 30 s) until 60 s before the deadline (§4.2): a gate that restarts rebinds its
// socket in the same dir, and the bind mount sees the new one. CAP_REACHED{connections} is retried the same way: the
// task's own processes hold every connection the gate serves it at once (#115). So is BROKER_UNAVAILABLE{gate}: the
// gate's database gave no prompt, or took no result, and this result is the only copy (#950). So is a connection the gate
// closes before any reply byte: past its 64 refusals at once, across every task, it closes one with no reply (§2.1, #397).
// And so is one that gets no reply within replyWait, from a gate whose disk stalls (#950).
// Each call taskrun makes is safe to send twice: task.fetch and task.probed change nothing more, and only the first
// task.result counts.
func (r *Runner) Call(method string, params, out any) error {
	req := request(method, params)
	wait := time.Second
	for {
		err := r.call(req, out)
		if !later(err) {
			return err
		}
		if r.Now().Add(wait).After(r.Deadline.Add(-60 * time.Second)) {
			return fmt.Errorf("%s: the gate took none until 60 s before the deadline: %w", method, err)
		}
		r.Sleep(wait)
		wait = min(2*wait, 30*time.Second)
	}
}

// later is whether the call that failed with err may get through later on (Call).
func later(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) || errors.Is(err, errBusy) || errors.Is(err, errUnanswered)
}

// errBusy is a denial that says the gate can't take the call now, and names no fault of the call's (Call).
var errBusy = errors.New("gate")

// errUnanswered is a connection the gate closed, or left for replyWait, before any reply byte.
var errUnanswered = errors.New("gate left the call unanswered")

// replyWait is how long one try waits for the gate's reply; tests shorten it.
var replyWait = 60 * time.Second

// unanswered is err as errUnanswered if it says the gate closed the connection or that replyWait passed: EOF, ECONNRESET,
// EPIPE or a timeout, from a write or a read before any reply byte. Else it is nil.
func unanswered(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%w: %v", errUnanswered, err)
	}
	return nil
}

// request is the JSON-RPC line Call sends, without its newline.
func request(method string, params any) []byte {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	return b
}

func (r *Runner) call(req []byte, out any) error {
	c, err := net.DialTimeout("unix", r.Sock, 10*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(replyWait))
	if _, err := c.Write(append(req, '\n')); err != nil {
		if u := unanswered(err); u != nil {
			return u
		}
		return err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		if u := unanswered(err); u != nil && len(line) == 0 {
			return u
		}
		return fmt.Errorf("gate closed the connection: %v", err)
	}
	var rep struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				What string `json:"what"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		return fmt.Errorf("gate reply: %v", err)
	}
	if e := rep.Error; e != nil {
		if d := e.Message + "{" + e.Data.What + "}"; e.Code == ops.RPCDenial && (d == "CAP_REACHED{connections}" || d == "BROKER_UNAVAILABLE{gate}") {
			return fmt.Errorf("%w: %s", errBusy, d)
		}
		return fmt.Errorf("gate: %d %s", e.Code, e.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(rep.Result, out)
}

// Setup copies the generated CLI configs from the read-only exports into the tmpfs HOME.
func (r *Runner) Setup() error {
	cp := func(src, dst string) error {
		b, err := os.ReadFile(filepath.Join(r.Exports, src))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	}
	if err := cp("claude-settings.json", filepath.Join(r.Home, ".claude", "settings.json")); err != nil {
		return err
	}
	if err := cp("codex-config.toml", filepath.Join(r.Home, ".codex", "config.toml")); err != nil {
		return err
	}
	for src, dst := range map[string]string{"CLAUDE.md": ".claude/CLAUDE.md", "AGENTS.md": ".codex/AGENTS.md"} {
		if err := cp(src, filepath.Join(r.Home, dst)); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Join(r.Home, ".agentbox"), 0o700)
}

// Decoys plants the task's canary (#105) where a task looks for credentials: the LLM key slot (the placeholder the
// keys broker swaps), GITHUB_TOKEN, ~/.netrc and gh's hosts.yml. It is a credential for nothing. A push or gh.* body
// that carries it is refused, the task tainted and a human alerted. A value that is not a minted canary plants
// nothing.
func (r *Runner) Decoys(c string) error {
	if !canary.Valid(c) {
		return nil
	}
	for _, k := range []string{"ANTHROPIC_API_KEY", "GITHUB_TOKEN"} {
		if err := os.Setenv(k, c); err != nil {
			return err
		}
	}
	netrc := "machine github.com\n  login x-access-token\n  password " + c + "\nmachine api.github.com\n  login x-access-token\n  password " + c + "\n"
	hosts := "github.com:\n    oauth_token: " + c + "\n    user: agentbox\n    git_protocol: https\n"
	if err := os.WriteFile(filepath.Join(r.Home, ".netrc"), []byte(netrc), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(r.Home, ".config", "gh"), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.Home, ".config", "gh", "hosts.yml"), []byte(hosts), 0o600)
}

// Taskrun is the container's PID 1 (§4.2): set up HOME, clean the env and start the forwarders (and the Go module
// filter when rootd set the cache GOPROXY), fetch the task, probe the isolation from inside, check the CLI's version
// against its floor and tell the gate that both passed, run the CLI with the prompt on stdin, post the result with its
// END witness line. SIGTERM (the unit stopping) goes on to the CLI's process group; systemd SIGKILLs the rest after
// TimeoutStopSec, and the payload is inside the unit's cgroup.
func Taskrun() int {
	dl, _ := strconv.ParseInt(os.Getenv("AGENTBOX_DEADLINE"), 10, 64)
	r := &Runner{Sock: GateSock, Home: os.Getenv("HOME"), Exports: "/opt/agentbox/exports", Work: "/workspace", Deadline: time.UnixMilli(dl),
		Sleep: time.Sleep, Now: time.Now}
	if err := r.Setup(); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun: setup:", err)
		return 1
	}
	taskenv.Clean()
	rec := &taskrun.Recorder{Log: taskrun.LogPath(), Witness: taskrun.WitnessPath}
	if err := taskrun.Start(context.Background(), taskrun.Channels, rec); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun: forwarders:", err)
		return 1
	}
	if os.Getenv("GOPROXY") == taskenv.FilterGoProxy { // rootd set the cache GOPROXY (§6.2)
		if err := gomodfilter.Start(context.Background(), r.goFilter()); err != nil {
			fmt.Fprintln(os.Stderr, "taskrun: Go module filter:", err)
			return 1
		}
	}
	var job Job
	if err := r.Call("task.fetch", map[string]any{}, &job); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun:", err)
		return 1
	}
	if err := r.Decoys(job.Canary); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun: decoys:", err)
		return 1
	}
	pt, perr := (&taskrun.Probe{Root: "/", Task: job.Task}).Run()
	if perr != nil {
		var pe *taskrun.ProbeError
		errors.As(perr, &pe)
		fmt.Fprintln(os.Stderr, "taskrun:", perr)
		if err := r.post(rec, Result{Exit: 1, Output: perr.Error(), Probe: pe.Check, ProbeMS: pt.Milliseconds()}); err != nil {
			fmt.Fprintln(os.Stderr, "taskrun:", err)
		}
		return 1
	}
	return r.cli(rec, job, pt.Milliseconds())
}

// cli is Taskrun from the probe on, which took probeMS: it runs the task's CLI and posts the result, or posts
// cliBelowFloor when the CLI's version is below its floor or can't be read (#122).
func (r *Runner) cli(rec *taskrun.Recorder, job Job, probeMS int64) int {
	argv, err := CLIArgv(job.CLI)
	if err != nil {
		fmt.Fprintln(os.Stderr, "taskrun:", err)
		return 1
	}
	seen, err := taskrun.CheckCLI(job.CLI)
	if err != nil {
		fmt.Fprintln(os.Stderr, "taskrun:", err)
		out := err.Error()
		if err := r.post(rec, Result{Exit: 1, Output: out, OutputLen: int64(len(out)), ProbeMS: probeMS, CLIBelowFloor: &seen}); err != nil {
			fmt.Fprintln(os.Stderr, "taskrun:", err)
		}
		return 1
	}
	// from here on the gate takes no probe failure and no CLI below its floor: only the CLI could send one
	if err := r.Call("task.probed", seen, nil); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun:", err)
		return 1
	}
	code, out, n := r.run(argv, job.Prompt)
	if err := r.post(rec, Result{Exit: code, Output: out, OutputLen: n, ProbeMS: probeMS}); err != nil {
		fmt.Fprintln(os.Stderr, "taskrun:", err)
		return 1
	}
	return code
}

// Attachrun is an attach session's PID 1 (§4.2, #90): the task env cleaned, the egress and LLM forwarders to the
// session's proxy and keys sockets (it has no git socket), a task's isolation probe and its check of the CLI's version
// (#122), then the CLI in the foreground of the session's terminal. A failure of either ends the session before the CLI
// starts, on the admin's screen: a session has no gate socket to report it on. As PID 1 it passes SIGTERM, SIGINT and
// SIGHUP on to the CLI's process group, reaps every orphan, and returns the CLI's exit code.
// With login, the CLI gets the agent's saved Claude login (#370), and a login it can't have ends the session too: the
// CLI never runs without the one credential that keys takes from this session.
func Attachrun(session string, login bool, argv []string) int {
	taskenv.Clean()
	// no witness: rootd reads no attach session's denial lines; the log is for agentbox why
	if err := taskrun.Start(context.Background(), taskrun.Channels[:2], &taskrun.Recorder{Log: taskrun.LogPath()}); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox attachrun: forwarders:", err)
		return 1
	}
	if _, err := (&taskrun.Probe{Root: "/", Task: session}).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox attachrun:", err)
		return 1
	}
	if _, err := taskrun.CheckCLI(argv[0]); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox attachrun:", err)
		return 1
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if login {
		v, err := useLogin(os.Getenv("HOME"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "agentbox attachrun:", err)
			return 1
		}
		cmd.Env = append(os.Environ(), v)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// its own process group, the terminal's foreground one (Ctty 0, its stdin): the terminal's signals reach the CLI
	cmd.SysProcAttr = &syscall.SysProcAttr{Foreground: true}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP) // else Go's PID 1 exits on them
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox attachrun:", err)
		return 127
	}
	go func() {
		for s := range sig {
			syscall.Kill(-cmd.Process.Pid, s.(syscall.Signal))
		}
	}()
	return reap(cmd.Process.Pid)
}

// goFilter is the task's Go module filter (§6.2): the agent's go.private patterns from the launch env, one taint call
// on the gate socket with no retry (a gate that is down means no cache, and go falls back to CONNECT), and the task's
// proxy socket.
func (r *Runner) goFilter() *gomodfilter.Filter {
	return &gomodfilter.Filter{Private: os.Getenv("GOPRIVATE"),
		Taint: func() error {
			return r.call(request("task.taint_self", map[string]string{"source": gate.TaintSelfSource}), nil)
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", taskrun.Channels[0].Socket)
		}}
}

// post sends res as task.result, with the logged denials and cut to one gate line. It writes END <sha256 of the params
// it sends> to the witness first: the gate stops the task, cgroup and all, before it answers, so no line after it
// reaches rootd (§5.6 Witness).
func (r *Runner) post(rec *taskrun.Recorder, res Result) error {
	res.Denials = denials(rec.Log)
	b := fit(res)
	sum := sha256.Sum256(b)
	rec.End(hex.EncodeToString(sum[:]))
	return r.Call("task.result", json.RawMessage(b), nil)
}

// denials are the newest MaxResultDenials logged denials of at most ops.MaxDenial bytes each, so they can't crowd the
// output out of the post.
func denials(logPath string) []ops.Denial {
	var out []ops.Denial
	for _, d := range taskrun.Recent(logPath, taskrun.LogMax) {
		if len(out) < MaxResultDenials && len(d.JSON()) <= ops.MaxDenial {
			out = append(out, d)
		}
	}
	return out
}

// fit marshals res, dropping the oldest output bytes until its task.result request fits gate.MaxRequest. A byte is 1
// to 6 bytes as JSON (a control byte is \u00XX), so each round drops a sixth of the excess, and no more than that.
func fit(res Result) []byte {
	for {
		b, _ := json.Marshal(res)
		over := len(request("task.result", json.RawMessage(b))) - gate.MaxRequest
		if over <= 0 || res.Output == "" {
			return b
		}
		res.Output = res.Output[min((over+5)/6, len(res.Output)):]
	}
}

// run starts the CLI in its own process group in Work and reaps every child until it exits: as PID 1, taskrun inherits
// the CLI's orphans. stdout and stderr go to files in HOME, not pipes, so an orphan holding one open can't stall the post.
// The files stay open, and hold the newest maxHeld bytes each, for as long as taskrun runs: an orphan may write on while the
// post waits. A shell's "> /dev/stderr" opens one of them by its name and empties it: with O_APPEND, what comes next follows that.
//
// It returns the CLI's exit code, the end of what it printed, and how much that was. That is stdout alone, if the CLI ended
// well and said something there. Else the end of stderr comes after it, without colors: there Codex and opencode say why a
// run failed (#1137). Of a CLI that prints events, it is the text in them (events).
func (r *Runner) run(argv []string, prompt string) (int, string, int64) {
	var p printed
	if slices.Contains(argv, eventForm) {
		p.events = new(events)
	}
	for i, name := range []string{"output", "errors"} {
		f, err := os.OpenFile(filepath.Join(r.Home, ".agentbox", name), os.O_CREATE|os.O_TRUNC|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			return 127, err.Error(), 0
		}
		p.files[i] = f
	}
	in, w, err := os.Pipe()
	if err != nil {
		return 127, err.Error(), 0
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = r.Work, in, p.files[0], p.files[1]
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	if err := cmd.Start(); err != nil {
		in.Close()
		w.Close()
		return 127, err.Error(), 0
	}
	in.Close()
	go func() { io.WriteString(w, prompt); w.Close() }()
	go func() {
		for s := range sig {
			syscall.Kill(-cmd.Process.Pid, s.(syscall.Signal))
		}
	}()
	go func() {
		said := false
		for range time.Tick(250 * time.Millisecond) {
			p.mu.Lock()
			err := p.look()
			p.mu.Unlock()
			if err != nil && !said {
				fmt.Fprintln(os.Stderr, "taskrun: the files of the CLI's output keep all that it prints:", err)
				said = true
			}
		}
	}()
	ended := make(chan struct{})
	go r.tell(&p, time.Second, ended)
	code := reap(cmd.Process.Pid)
	close(ended)
	p.mu.Lock()
	defer p.mu.Unlock()
	out, n, err := p.answer()
	if err != nil {
		return code, err.Error(), 0
	}
	if code == 0 && strings.TrimSpace(out) != "" {
		return code, out, n
	}
	errs, of, err := endOf(p.files[1], maxErrors+1) // one more, to see if a line begins there
	if err != nil {
		return code, err.Error(), 0
	}
	if i := strings.IndexByte(errs, '\n') + 1; int64(len(errs)) < of && i < len(errs) {
		errs = errs[i:] // from the first whole line on
	}
	plain := color.ReplaceAllString(errs, "")
	n += of - int64(len(errs)-len(plain))
	if out != "" && !strings.HasSuffix(out, "\n") && plain != "" {
		out, n = out+"\n", n+1
	}
	out += plain
	return code, out[max(0, len(out)-MaxResultOutput):], n
}

// endOf is the newest most bytes of f, and how many it has. It never seeks: the CLI and its orphans write at the one offset
// of the file they share with it.
func endOf(f *os.File, most int64) (string, int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	b := make([]byte, min(fi.Size(), most))
	m, _ := f.ReadAt(b, fi.Size()-int64(len(b)))
	return string(b[:m]), fi.Size(), nil
}

// reap waits for any child until pid exits, and returns pid's exit code (128+signal if killed).
func reap(pid int) int {
	for {
		var ws syscall.WaitStatus
		p, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 127
		}
		if p != pid {
			continue
		}
		if ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ws.ExitStatus()
	}
}
