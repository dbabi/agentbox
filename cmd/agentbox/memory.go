package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"agentbox/internal/escape"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
)

// cmdMemory is what a person does with the facts of shared memory (§8, #958). agentbox memory review lists those that wait, and with
// --id shows one with its text, releases it or rejects it. agentbox memory purge deletes one. A release and a purge wait for an
// approver's signature on the laptop. A reject runs at once.
func cmdMemory(args []string) error {
	if len(args) == 0 || args[0] != "review" && args[0] != "purge" {
		return usageError("memory: expected review or purge")
	}
	what, purge := "memory "+args[0], args[0] == "purge"
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	id := fs.String("id", "", "the fact (fact_...), which the list names")
	var agent string
	var all, release, reject bool
	if !purge {
		fs.StringVar(&agent, "agent", "", "list only what an agent of this name wrote")
		fs.BoolVar(&all, "all", false, "list every fact, in every state")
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
	case one && (given["agent"] || all), !one && (release || reject), release && reject:
		return usageError(what + ": expected [--agent A] [--all], or --id FACT with at most one of --release and --reject")
	case !one:
		return memoryList(agent, all)
	}

	req := map[string]any{"op": "memory.purge", "factId": *id}
	if !purge {
		line, err := memoryCall(map[string]any{"op": "memory.get", "factId": *id}, what)
		if err != nil {
			return err
		}
		var rep struct {
			Fact fact `json:"fact"`
		}
		if err := decodeLine(line, &rep, false); err != nil {
			return err
		}
		if !release && !reject {
			page, next := rep.Fact.page()
			if err := showDoc(page, os.Stdin); err != nil {
				return err
			}
			for _, l := range next {
				fmt.Println(l) // not in the pager: at 80 columns that breaks a command which a person copies
			}
			return nil
		}
		req = map[string]any{"op": "memory.review", "factId": *id, "decision": "reject", "bodyHash": rep.Fact.BodyHash}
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
		Fields: []string{"== written by an agent: untrusted text =="}, // a q never skips a field
		Text:   append(render.Untrusted("title", f.Title), render.Untrusted("body", f.Body)...),
		Footer: []string{"== end of the agent's text =="},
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
