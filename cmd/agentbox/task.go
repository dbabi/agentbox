package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/ops"
	"agentbox/internal/rootd"
	"agentbox/internal/secrets"
	"agentbox/internal/task"
)

// cmdTask is the human side of tasks (§4.2), on rootd-admin.sock: new reads the prompt on stdin.
func cmdTask(args []string) error {
	if len(args) == 0 {
		return errors.New("task: expected new, watch, stop, list, show, result or undo")
	}
	fs := flag.NewFlagSet("task "+args[0], flag.ContinueOnError)
	req := map[string]any{"op": "task." + args[0]}
	switch args[0] {
	case "new":
		agent := fs.String("agent", "", "the agent that runs it")
		cli := fs.String("cli", "claude", "claude, codex or opencode")
		asks := fs.Int("asks", 0, "the task's ask budget, 0 to 10 (default: budgets.toml's ask.per_task, 3)")
		deadline := fs.Duration("deadline", rootd.DefaultDeadline, "how long it may run, at most 2h")
		ack := fs.Int("ack-secrets", 0, "start although the workspace scan found this many credentials (the count it reported)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *ack > 0 {
			req["ackSecrets"] = *ack
		}
		if isTTY(os.Stdin) {
			fmt.Fprintln(os.Stderr, "Type what the agent should do. Then press Enter and Ctrl-D.")
		}
		p, err := io.ReadAll(io.LimitReader(os.Stdin, gate.MaxPrompt+1))
		if err != nil {
			return err
		}
		if gate.PromptLen(string(p)) > gate.MaxPrompt {
			return fmt.Errorf("task new: the prompt on stdin is over %d bytes as JSON, where a newline or quote counts 2 bytes and another control byte 6", gate.MaxPrompt)
		}
		req["agent"], req["cli"], req["deadline"], req["prompt"] = *agent, *cli, deadline.String(), string(p)
		fs.Visit(func(f *flag.Flag) { // rootd takes budgets.toml's default when --asks is not given (#349)
			if f.Name == "asks" {
				req["asks"] = *asks
			}
		})
		return taskNew(req)
	case "stop":
		id := fs.String("task", "", "task id")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req["task"] = *id
		return taskStop(req)
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
	case "show":
		id := fs.String("task", "", "task id")
		asJSON := fs.Bool("json", false, `rootd's answer as JSON, each rune internal/escape refuses written \uXXXX`)
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return taskShow(os.Stdout, *id, *asJSON)
	case "result", "watch":
		id := fs.String("task", "", "task id")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if args[0] == "watch" {
			return taskWatch(*id)
		}
		return taskResult(*id)
	case "undo":
		id := fs.String("task", "", "the task whose start snapshot the workspace goes back to, once an approver signs it")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req["task"] = *id
		return taskUndo(req)
	default:
		return fmt.Errorf("task: unknown subcommand %q", args[0])
	}
	return adminCall(req, "task "+args[0])
}

// taskNew is `agentbox task new`: rootd answers once the task runs, long before it has an answer. So it also says how to see what the task does,
// and that in the end (#1131, #1143), on stderr, since scripts read the reply on stdout.
func taskNew(req map[string]any) error {
	line, err := adminLine(req, "task new")
	fmt.Print(printable(string(line)))
	var rep struct{ Task string }
	if err == nil && json.Unmarshal(line, &rep) == nil && ids.Is(ids.Task, rep.Task) {
		fmt.Fprintf(os.Stderr, "The task runs. This shows what it does, and its answer in the end: agentbox task watch --task %s\n", rep.Task)
	}
	return err
}

// taskUndo is `agentbox task undo --task T`: nothing changes until an approver signs the restore. It also says what the restore keeps, since
// that counts against the agent's disk limit (#1090).
func taskUndo(req map[string]any) error {
	line, err := adminLine(req, "task undo")
	printReply(line)
	var rep struct {
		PreRestore string `json:"preRestore"`
	}
	if err == nil && json.Unmarshal(line, &rep) == nil && ids.Is(ids.Snap, rep.PreRestore) {
		fmt.Printf("The undo keeps the files that it replaces in snapshot %[1]s, on the agent's disk. To free that room afterwards: agentbox snapshot remove --id %[1]s\n",
			rep.PreRestore)
	}
	return err
}

// taskStop is `agentbox task stop --task T`. rootd says ok only once each task below T has stopped too (#1031).
func taskStop(req map[string]any) error {
	line, err := adminLine(req, "task stop")
	fmt.Print(printable(string(line)))
	var rep struct{ Below []string }
	if err != nil && json.Unmarshal(line, &rep) == nil && len(rep.Below) > 0 {
		return errors.New("task stop: a task below it may still run. Run the command again")
	}
	return err
}

// taskShow is `agentbox task show --task T [--json]` (#355): rootd-admin.sock's task.show, which answers from rootd.db
// alone, never agentboxd. Each field prints as key=value through whoVal, so no byte GitHub or a task chose drives the
// terminal or starts a field, then result_altered when the result agentboxd's stop sent doesn't hash to the witness END.
// --json prints rootd's line with each rune internal/escape refuses as \uXXXX: the same JSON, safe for a terminal.
func taskShow(out io.Writer, id string, asJSON bool) error {
	line, err := adminLineFor(map[string]any{"op": "task.show", "id": id}, "task show", time.Minute)
	if err != nil || asJSON {
		fmt.Fprint(out, printable(string(line)))
		return err
	}
	var v rootd.TaskShow
	if err := json.Unmarshal(line, &v); err != nil {
		return fmt.Errorf("task show: rootd's answer does not decode: %v", err)
	}
	for _, l := range showLines(v) {
		fmt.Fprintln(out, l)
	}
	return nil
}

// watchEvery is the pause between two looks at a task that runs, watchQuiet how long nothing new comes before the first word on that, and
// watchTry how long a box that doesn't answer gets, as it does while agentbox updates itself. Tests shorten them.
var watchEvery, watchQuiet, watchTry = time.Second, 30 * time.Second, 2 * time.Minute

// taskWatch is `agentbox task watch --task T` (#1143): what the task's CLI has printed lately, then each new line as it comes, and once the
// task has ended, what task result prints. The lines are the task's own. What this command says itself goes to stderr, in round brackets.
func taskWatch(id string) error {
	note := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "("+format+")\n", a...) }
	var from int64
	var heard, news time.Time // the last answer, and the last one with new lines. Before the first answer a refusal counts at once
	quiet, lost := watchQuiet, false
	for ; ; time.Sleep(watchEvery) {
		line, err := adminLineFor(map[string]any{"op": "task.output", "id": id, "from": from}, "task watch", time.Minute)
		if err != nil && time.Since(heard) > watchTry {
			fmt.Print(printable(string(line)))
			return err
		}
		if unread(os.Stdout.Fd()) {
			return errors.New("task watch: nobody reads this any more. The task goes on")
		}
		if err != nil {
			if !lost {
				note("the box doesn't answer. This tries again for %s", watchTry)
			}
			lost = true
			continue
		}
		var v struct {
			EndedAt, At int64
			Text        string
		}
		if err := json.Unmarshal(line, &v); err != nil {
			return fmt.Errorf("task watch: rootd's answer does not decode: %v", err)
		}
		if heard.IsZero() {
			if v.EndedAt != 0 { // its lines are there for a minute at most
				return taskResult(id)
			}
			note("the task writes these lines: read them as untrusted text. Ctrl-C ends this view, not the task")
		}
		if heard.IsZero() || lost { // what comes now says nothing of the time before
			news = time.Now()
		}
		heard, lost = time.Now(), false
		if v.Text != "" {
			if v.At > from {
				note("%s before this left out", countOf(v.At-from, "byte", "bytes"))
			}
			fmt.Print(printable(v.Text))
			from, news, quiet = v.At+int64(len(v.Text)), heard, watchQuiet
		}
		if v.EndedAt != 0 {
			if from > 0 {
				fmt.Println()
			}
			return taskResult(id)
		}
		if still := time.Since(news); still >= quiet {
			note("nothing new for %s%s", still.Round(time.Second), costSoFar(id))
			quiet *= 2
		}
	}
}

// taskResult is `agentbox task result --task T` (#950): the end of what the task's CLI printed, from agentboxd's row of the
// task, and before it what a task that another one sent said on the bus (#33). The task wrote all of it, so it stands below a
// line that says so. Of an output that agentboxd dropped, for the task's canary in it (#292), it says that. A line for each
// task that it sent comes last, and the first line says how many those are, because the text above them can look like one, and what
// the task cost. Of a task that failed, a line says why the box refused its model (refusedText). A task with no answer gets one line on
// stderr.
func taskResult(id string) error {
	line, err := adminLineFor(map[string]any{"op": "task.result", "id": id}, "task result", time.Minute)
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	var v struct {
		State, Reason   string
		Result          *bus.Result
		Bus             *bus.A2ATask
		Children        []rootd.TaskChild
		Cost, CostOfAll *keys.Cost
		NoCost          bool
	}
	if err := json.Unmarshal(line, &v); err != nil {
		return fmt.Errorf("task result: rootd's answer does not decode: %v", err)
	}
	state, sent, text := v.State, "", ""
	if v.Reason != "" {
		state += ", " + v.Reason
	}
	for _, c := range v.Children {
		sent += childLine(c) + "\n"
	}
	if v.Bus != nil {
		text = busText(v.Bus)
	}
	r, cost := v.Result, costText(v.Cost, v.CostOfAll)
	if v.NoCost {
		cost = ", cost unknown: agentbox-keys doesn't answer"
	}
	if r == nil && text == "" {
		fmt.Fprint(os.Stderr, printable(fmt.Sprintf("%s: no result (%s)%s\n", id, state, cost)))
		fmt.Print(printable(sent))
		return exitCode(1)
	}
	head := id + ": " + state
	if r != nil {
		of := max(r.OutputLen, int64(len(r.Output))) // the task's own count, and U+FFFD is longer than the byte it stands for
		head = fmt.Sprintf("%s: %s, exit %d, the last %d of %d bytes", id, v.State, r.Exit, len(r.Output), of)
	}
	head += cost
	if n := len(v.Children); n > 0 {
		head += fmt.Sprintf(", child lines at the end: %d", n)
	}
	if r != nil && v.State == bus.Failed {
		head += refusedText(r.Denials)
	}
	if r != nil && r.Withheld {
		head += "\n\noutput withheld: it held a planted credential"
	}
	if r != nil && !r.Withheld {
		if text != "" {
			text += "\noutput:\n"
		}
		text += wholeLines(r.Output)
	}
	if text != "" || !r.Withheld {
		head += "\nwritten by the task: read it as untrusted text\n"
	}
	fmt.Print(printable(head + "\n" + text + sent))
	return nil
}

// refusedText is a line with the newest refusal of a request to the task's model that it reports, in the box's own words, and "" if it
// reports none. A CLI can leave them out: of a 429, Codex says only the status (#1137). A dropped_field is none: the box's own model answered
// that request.
func refusedText(reported []ops.Reported) string {
	for _, e := range reported {
		model := strings.HasPrefix(e.Code, "KEYS_") && e.What != "dropped_field" || e.Code == "BROKER_UNAVAILABLE" && e.What == "llm"
		if c, ok := ops.LookupCode(e.Code); ok && model {
			return "\nthe task reports that the box refused a request to its model (" + e.Code + "): " + ops.Deny(c, e.What, ops.Slots{}).Msg
		}
	}
	return ""
}

// costText is what a task cost, and what it cost with all that it started if that is more (#1132): "" for one that sent no request to a vendor. What
// is still held, for its own requests and for those of all that it started, stands behind that, as in budget show.
func costText(own, all *keys.Cost) string {
	if own == nil {
		return ""
	}
	s, held := ", cost "+dollars(own.Spent), own.Held
	if all != nil {
		s, held = s+" ("+dollars(all.Spent)+" with all that it started)", all.Held
	}
	return s + heldText(held)
}

// costSoFar is costText for a task that runs, or nothing if the box can't say what it cost.
func costSoFar(id string) string {
	var v struct{ Cost, CostOfAll *keys.Cost }
	line, err := adminLineFor(map[string]any{"op": "task.result", "id": id}, "task result", time.Minute)
	if err != nil || json.Unmarshal(line, &v) != nil {
		return ""
	}
	return costText(v.Cost, v.CostOfAll)
}

// busText is what a task said with bus.task.update: its message, then each artifact below its number, name and description.
func busText(t *bus.A2ATask) string {
	var out []string
	add := func(what string, parts []bus.Part) {
		what += ":\n"
		for _, p := range parts {
			what += wholeLines(p.Text)
		}
		out = append(out, what)
	}
	if m := t.Status.Message; m != nil {
		add("message", m.Parts)
	}
	for _, a := range t.Artifacts {
		what := "artifact " + a.ArtifactID
		if a.Name != "" {
			what += " name=" + whoVal(a.Name)
		}
		if a.Description != "" {
			what += " description=" + whoVal(a.Description)
		}
		add(what, a.Parts)
	}
	return strings.Join(out, "\n")
}

// wholeLines is s with a line feed at its end, unless it is empty.
func wholeLines(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

// childLine is a line for a task that a task sent (§7), in task show and task result.
func childLine(c rootd.TaskChild) string {
	return "child " + whoVal(c.Task) + " agent=" + whoVal(c.Agent) + " state=" + whoVal(c.State)
}

// showLines are task show's lines: the task, each ask, the counters, the denial counts, the witness and each of its
// lines with its verdict, the result, each task-reported denial, and each task that it sent.
func showLines(v rootd.TaskShow) []string {
	ts := func(ms int64) string {
		if ms == 0 {
			return ""
		}
		return utcMs(ms)
	}
	n := func(x int64) string { return strconv.FormatInt(x, 10) }
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	kv := func(head string, fs [][2]string) string {
		b := []string{head}
		for _, f := range fs {
			if f[1] != "" {
				b = append(b, f[0]+"="+whoVal(f[1]))
			}
		}
		return strings.Join(b, " ")
	}
	out := []string{kv("task "+whoVal(v.Task), [][2]string{{"agent", v.Agent}, {"origin", v.Origin}, {"trace", v.Trace},
		{"chain", strings.Join(v.Chain, ",")}, {"start", ts(v.Start)}, {"end", ts(v.End)}, {"endReason", v.EndReason}})}
	for _, a := range v.Asks {
		out = append(out, kv("ask "+whoVal(a.ID), [][2]string{{"op", a.Op}, {"state", a.State}, {"reason", a.Reason}, {"askReason", a.AskReason},
			{"next", a.Next}, {"created", ts(a.CreatedAt)}, {"result", string(a.Result)}}))
	}
	c := v.Counters
	out = append(out, kv("counters", [][2]string{{"asksBudget", n(c.AsksBudget)}, {"asksUsed", n(c.AsksUsed)}, {"asksGranted", n(c.AsksGranted)},
		{"asksCreated", n(c.AsksCreated)}, {"quoteItems", n(c.QuoteItems)}, {"quoteDeny", n(c.QuoteDeny)}, {"trace.quoteItems", n(c.Trace.QuoteItems)},
		{"trace.quoteDeny", n(c.Trace.QuoteDeny)}, {"trace.asksCreated", n(c.Trace.AsksCreated)}}))
	for _, d := range v.Denials {
		out = append(out, kv("denials", [][2]string{{"code", d.Code}, {"by", d.By}, {"count", n(d.Count)}}))
	}
	if w := v.Witness; w != nil {
		tainted := ""
		if w.Tainted != nil {
			tainted = yes(*w.Tainted)
		}
		out = append(out, kv("witness", [][2]string{{"kinds", strings.Join(w.Kinds, ",")}, {"mismatches", n(w.Mismatches)}, {"bad", n(w.Bad)},
			{"dropped", n(w.Dropped)}, {"end", w.End}, {"incomplete", yes(w.Incomplete)}, {"tainted", tainted}, {"alerted", yes(w.Alerted)}}))
		for _, l := range w.Lines {
			out = append(out, "line "+whoVal(l.Verdict)+" "+whoVal(l.Line))
		}
	}
	if r := v.Result; r != nil {
		out = append(out, kv("result", [][2]string{{"sha256", r.SHA256}, {"len", n(r.Len)}, {"altered", yes(r.Altered)}}))
		if r.Altered {
			out = append(out, "result_altered")
		}
	}
	for _, e := range v.Reported {
		sub := ""
		if e.Subject != nil {
			b, _ := json.Marshal(e.Subject)
			sub = string(b)
		}
		out = append(out, kv("reported "+whoVal(e.ID), [][2]string{{"code", e.Code}, {"what", e.What}, {"op", e.Op}, {"subject", sub}}))
	}
	for _, c := range v.Children {
		out = append(out, childLine(c))
	}
	return out
}

// cmdTaskrun is the task container's PID 1.
func cmdTaskrun(args []string) error {
	if err := parse(flag.NewFlagSet("taskrun", flag.ContinueOnError), args); err != nil {
		return err
	}
	os.Exit(task.Taskrun())
	return nil
}

// cmdBrokerStub stands in for a broker (proxy, keys or git, weeks 7-8) on a test box: it binds each task's
// /run/agentbox-<svc>/t/<task>/<svc>.sock on rootd's register, rebinds rootd's live tasks at start, and answers every
// line with its pid, so a task sees a restart as a new pid on the same socket path.
func cmdBrokerStub(args []string) error {
	fs := flag.NewFlagSet("broker-stub", flag.ContinueOnError)
	svc := fs.String("svc", "", "proxy, keys or git")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *svc != "proxy" && *svc != "keys" && *svc != "git" {
		return errors.New("broker-stub: --svc must be proxy, keys or git")
	}
	if err := serviceFilter(); err != nil { // as the broker it stands in for
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	ctl, ok := ls["svc-"+*svc]
	if !ok {
		return errors.New("broker-stub: want the svc-" + *svc + " socket from systemd")
	}
	pid := strconv.Itoa(os.Getpid())
	s := &gate.Server{Dir: "/run/agentbox-" + *svc, Name: *svc, AgentIDs: func(a string) (uint32, uint32, error) { return uidOf("ag-" + a) },
		Handle: func(t string, _ []byte) []byte {
			return []byte(`{"ok":true,"svc":"` + *svc + `","task":"` + t + `","pid":` + pid + `}`)
		}}
	if err := rebindLive("/run/agentbox-rootd/resolve-"+*svc+".sock", 10*time.Second, s.Rebind); err != nil {
		return err
	}
	sdNotify("READY=1")
	return s.ServeControl(ctl)
}

// cmdSecretscan is the credential scan's entry in its transient unit (#104): rootd binds the workspace at --dir and reads
// the JSON report on stdout. It names the network interfaces it can see, so rootd can refuse a scan that had a network.
// With --stdin it first reads the box's key, which each hit's MAC is made under (#224), and the SHA-256 of each canary
// the workspace's tasks were given (#289): a match that is one of them is counted, not a hit.
func cmdSecretscan(args []string) error {
	fs := flag.NewFlagSet("secretscan", flag.ContinueOnError)
	dir := fs.String("dir", "", "the tree to scan")
	fromStdin := fs.Bool("stdin", false, "first read from stdin the key for each hit's MAC, then canary SHA-256s, one hex line each: a match that is a canary is no hit")
	if err := parse(fs, args); err != nil {
		return err
	}
	var in secrets.Input
	if *fromStdin {
		var err error
		if in, err = secrets.ReadInput(os.Stdin); err != nil {
			return err
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	r, err := secrets.Scan(*dir, in)
	if err != nil && r.Stopped == nil { // rootd tells the admin what stopped the scan, and how to delete it
		return err
	}
	r.Netdevs = []string{}
	for _, i := range ifs {
		r.Netdevs = append(r.Netdevs, i.Name)
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
