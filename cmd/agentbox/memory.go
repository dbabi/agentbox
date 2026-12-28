package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"agentbox/internal/escape"
	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/accounts"
)

// cmdMemory is what a person does with the facts of shared memory (§8, #958). agentbox memory review lists those that wait, with --bound
// those that wait for nobody (#963), and with --id shows one with its text, releases it or rejects it. agentbox memory purge deletes
// one. A release and a purge wait for an approver's signature on the laptop. A reject runs at once.
func cmdMemory(args []string) error {
	if len(args) == 0 || args[0] != "review" && args[0] != "purge" {
		return usageError("memory: expected review or purge")
	}
	what, purge := "memory "+args[0], args[0] == "purge"
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	id := fs.String("id", "", "the fact (fact_...), which the list names")
	var agent string
	var all, bound, text, release, reject bool
	if !purge {
		fs.StringVar(&agent, "agent", "", "list only what an agent of this name wrote")
		fs.BoolVar(&all, "all", false, "list every fact, in every state")
		fs.BoolVar(&bound, "bound", false, "list the notes that belong to the present taint of a workspace, by hash and size")
		fs.BoolVar(&text, "text", false, "with --bound: print each of them with its text")
		fs.BoolVar(&release, "release", false, "let agents read the fact, once an approver signs that on the laptop")
		fs.BoolVar(&reject, "reject", false, "take the fact from agents at once and for good")
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch one := given["id"]; {
	case one && !ids.Is(ids.Fact, *id), purge && !one:
		return usageError(what + ": --id must be a fact's id, fact_ and a ULID")
	case given["agent"] && !accounts.ValidName(agent):
		return usageError(what + ": --agent must be an agent's name")
	case one && (given["agent"] || all), !one && (release || reject), release && reject, bound && (one || all), text && !bound:
		return usageError(what + ": expected [--agent A] [--all], --bound [--agent A] [--text], or --id FACT with at most one of --release and --reject")
	case bound:
		return memoryBound(agent, text)
	case !one:
		return memoryList(agent, all)
	}

	req := map[string]any{"op": "memory.purge", "factId": *id}
	if !purge {
		f, err := memoryFact(*id)
		if err != nil {
			return err
		}
		if !release && !reject {
			page, next := f.page()
			if err := showDoc(page, os.Stdin); err != nil {
				return err
			}
			for _, l := range next {
				fmt.Println(l) // not in the pager: at 80 columns that breaks a command which a person copies
			}
			return nil
		}
		req = map[string]any{"op": "memory.review", "factId": *id, "decision": "reject", "bodyHash": f.BodyHash}
		if release {
			req["decision"] = "release"
		}
	}
	line, err := memoryCall(req, what)
	if err == nil {
		printReply(line)
	}
	return err
}

// memoryCall is adminLine for a call about facts: the error of a refusal has its word and its sentence.
func memoryCall(req map[string]any, what string) ([]byte, error) {
	line, err := adminLine(req, what)
	var no struct {
		Reason string `json:"reason"`
		Error  string `json:"error"`
	}
	if err != nil && json.Unmarshal(line, &no) == nil {
		for _, s := range []string{no.Reason, no.Error} {
			if s != "" {
				err = fmt.Errorf("%w: %s", err, s)
			}
		}
	}
	return line, err
}

// fact is a fact as rootd gives it, which checks each value. memory.list gives the first ten.
type fact struct {
	ID         string   `json:"id"`
	Scope      string   `json:"scope"`
	State      string   `json:"state"`
	Tainted    bool     `json:"tainted"`
	Author     string   `json:"author"`
	Task       string   `json:"task"`
	CreatedAt  int64    `json:"createdAt"`
	ExpiresAt  int64    `json:"expiresAt"`
	Bytes      int64    `json:"bytes"` // of the body
	Title      string   `json:"title"`
	Chain      []string `json:"chain"`
	Trace      string   `json:"trace"`
	Bound      bool     `json:"bound"`
	ApprovedBy string   `json:"approvedBy"`
	BodyHash   string   `json:"bodyHash"`
	Body       string   `json:"body"`
}

// memoryFact is the fact id with its text.
func memoryFact(id string) (fact, error) {
	var rep struct {
		Fact fact `json:"fact"`
	}
	line, err := memoryCall(map[string]any{"op": "memory.get", "factId": id}, "memory review")
	if err == nil {
		err = decodeLine(line, &rep, false)
	}
	return rep.Fact, err
}

// shown is the fact's state, or expired.
func (f fact) shown() string {
	return memory.Fact{State: f.State, Expires: f.ExpiresAt}.Shown(time.Now())
}

// memoryFacts are all facts of memory.list, over as many answers as that takes, and how many notes of ended epochs there are.
func memoryFacts(agent string, all bool) (facts []fact, ended int64, err error) {
	req := map[string]any{"op": "memory.list", "agent": agent, "all": all}
	for more := true; more; {
		var rep struct {
			Facts []fact `json:"facts"`
			More  bool   `json:"more"`
			Ended int64  `json:"ended"`
		}
		line, err := memoryCall(req, "memory review")
		if err == nil {
			err = decodeLine(line, &rep, false)
		}
		if err != nil {
			return nil, 0, err
		}
		facts, ended, more = append(facts, rep.Facts...), rep.Ended, rep.More
		if more {
			req["after"] = facts[len(facts)-1].ID // rootd refuses an empty page with more behind it
		}
	}
	return facts, ended, nil
}

// memoryList prints a line for each fact, the oldest first, and then how many of them wait for a person.
func memoryList(agent string, all bool) error {
	facts, ended, err := memoryFacts(agent, false)
	if err != nil {
		return err
	}
	by := ""
	if agent != "" {
		by = " by " + agent // so that a mistyped name doesn't look like an empty list of all
	}
	tail := []string{fmt.Sprintf("%d facts%s wait: agentbox memory review --id FACT", len(facts), by)}
	switch len(facts) {
	case 0:
		tail[0] = "no fact" + by + " waits for a review"
	case 1:
		tail[0] = "1 fact" + by + " waits: agentbox memory review --id FACT"
	}
	switch {
	case ended == 1:
		tail = append(tail, "1 note of an ended epoch needs nothing and goes within 30 days: agentbox memory review --all shows it")
	case ended > 1:
		tail = append(tail, fmt.Sprintf("%d notes of ended epochs need nothing and go within 30 days: agentbox memory review --all shows them", ended))
	}
	if all { // a row doesn't say whether its epoch has ended, so the ones that wait are counted above
		if facts, _, err = memoryFacts(agent, true); err != nil {
			return err
		}
	}
	d := render.Doc{Footer: tail}
	for _, f := range facts {
		taint := "clean"
		if f.Tainted {
			taint = "tainted"
		}
		d.Header = append(d.Header, fmt.Sprintf("%s %s %s %s by %s in %s %s %d bytes %s", f.ID, f.Scope, f.shown(), taint, f.Author, f.Task, utc(f.CreatedAt), f.Bytes, escape.Name(f.Title)))
	}
	return showDoc(d, nil)
}

// lostWait is how long memoryBound asks for texts in vain: with an agentboxd that hangs, each question takes a minute. A var: a test
// lowers it.
var lostWait = time.Minute

// memoryBound prints the notes that count for the present taint of each tainted workspace, or of agent's alone, the newest first (#963):
// by hash and size, as the review of that workspace has them, or with text as --id shows each, in one pager. It decides nothing.
func memoryBound(agent string, text bool) error {
	req, again := map[string]any{"op": "memory.bound"}, "agentbox memory review --bound"
	if agent != "" {
		req["agent"], again = agent, again+" --agent "+agent
	}
	var rep struct {
		Agents []rootd.BoundAgent `json:"agents"`
	}
	line, err := memoryCall(req, "memory review")
	switch {
	case err == nil && len(line) > maxReply: // 17 agents can have as many, and one can't
		err = errors.New("memory review: too many notes for one list; ask for one agent's: --agent A")
	case err == nil:
		err = decodeLine(line, &rep, false)
	}
	if err != nil {
		return err
	}
	if len(rep.Agents) == 0 {
		fmt.Println("no fact is bound: no workspace is tainted")
	}
	var d render.Doc // a part for each agent and each of its notes: q goes to the next one
	var in io.Reader // the list doesn't stop
	if text {
		in = os.Stdin
	}
	var unknown error
	var lost time.Duration // in questions for a text that failed
	has := false
	for _, a := range rep.Agents {
		d.Parts = append(d.Parts, render.Part{Name: a.Agent, Text: a.Agent + ": " + a.Line + "\n"})
		if a.Unknown {
			unknown = exitCode(1)
		}
		for _, n := range a.Facts {
			has = true
			shows := n.String()
			if text {
				f, err, began := fact{}, errors.New("not asked for: the ones before it took too long"), time.Now()
				if lost < lostWait {
					f, err = memoryFact(n.ID)
				}
				if err == nil {
					p, _ := f.page()
					shows = strings.Join(slices.Concat(p.Header, p.Fields, p.Text, p.Footer), "\n")
				} else { // one that can't be read hides no other
					lost += time.Since(began)
					shows, unknown = n.ID+" can't be shown: "+err.Error(), exitCode(1)
				}
			}
			d.Parts = append(d.Parts, render.Part{Name: n.ID, Text: shows + "\n"})
		}
	}
	if err := showDoc(d, in); err != nil {
		return err
	}
	switch hide := "to hide one:  agentbox memory review --id FACT --reject"; {
	case has && text:
		fmt.Println(hide + "\nto keep a note for good, put it into the standing text of all agents: agentbox procedural show, then set")
	case has:
		fmt.Println("to read them: " + again + " --text\n" + hide)
	}
	return unknown
}

// showDoc prints d with main's pager, which stops at each full page if in is a terminal too. An agent's text can be longer than a
// line. The pager breaks it, and not the terminal, so no part of it gets to the left edge. That goes for a pipe too: 80 columns.
func showDoc(d render.Doc, in io.Reader) error {
	rows, cols, _ := render.TermSize(os.Stdout)
	if err := render.Pager(os.Stdout, in, d, rows, cols); err != io.EOF { // the end of in: nothing is asked here
		return err
	}
	return nil
}

// page is all there is about one fact: agentbox's own lines at the left edge, and the agent's title and body between two marks. next
// is the commands for a decision about it.
func (f fact) page() (d render.Doc, next []string) {
	state := f.shown()
	readers, taint, bound, dates := render.Readers(f.Scope), "clean", "no", "written "+utc(f.CreatedAt)
	const skip = ": clean tasks skip it, and a task that asks for it gets tainted"
	if f.Tainted {
		taint = "tainted"
	}
	switch {
	case state == memory.Quarantined && f.Tainted:
		taint += ", also after a release" + skip
	case state == memory.Active:
		readers = strings.TrimPrefix(readers, "after a release ")
		if f.Tainted && !f.Bound { // the readers of a bound one are tainted already
			taint += skip
		}
	case state != memory.Quarantined:
		readers = "no agent can read it"
	}
	switch {
	case f.Bound && state == memory.Active:
		bound = "yes: only for tasks in the workspace that it was written in, until that is cleared or restored"
	case f.Bound && state == memory.Quarantined:
		bound = "no longer: its workspace was cleared or restored since"
	case f.Bound:
		bound = "yes"
	}
	switch {
	case state == memory.Expired:
		dates += ", expired " + utc(f.ExpiresAt)
	case state == memory.Forgotten: // the daily sweep deletes it, whatever its date
	case f.ExpiresAt != 0:
		dates += ", expires " + utc(f.ExpiresAt)
	default:
		dates += ", never expires"
	}
	writer := fmt.Sprintf("%s in %s, %s", f.Author, f.Task, strings.Join(f.Chain, " > "))
	if f.Trace != "" {
		writer += ", " + f.Trace
	}
	d = render.Doc{
		Header: []string{
			f.ID + " " + state,
			"scope    " + f.Scope + ": " + readers,
			"writer   " + writer,
			"taint    " + taint,
			"bound    " + bound,
			"dates    " + dates,
			"sha256   " + f.BodyHash,
		},
		Fields: []string{map[bool]string{false: "== written by an agent: untrusted text ==", true: "== the fact =="}[fault.On("page-marks")]}, // a q never skips a field
		Text:   append(render.Untrusted("title", f.Title), render.Untrusted("body", f.Body)...),
		Footer: []string{"== end of the agent's text =="},
	}
	if fault.On("page-title") {
		d.Text = render.Untrusted("title", f.Title)
	}
	if f.ApprovedBy != "" {
		d.Header = append(d.Header, "approved "+f.ApprovedBy)
	}
	if state == memory.Quarantined {
		next = append(next, "to release: agentbox memory review --id "+f.ID+" --release")
	}
	if state == memory.Quarantined || state == memory.Active {
		next = append(next, "to reject:  agentbox memory review --id "+f.ID+" --reject")
	}
	return d, append(next, "to purge:   agentbox memory purge --id "+f.ID)
}
