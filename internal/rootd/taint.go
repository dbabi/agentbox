package rootd

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/escape"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
)

// subjectsWait is the one deadline of a taintOf call, for its connection and all its questions: an auditd that hangs costs
// agentbox status this once, not once for each agent, and the CLI gives up after 10 s. A var: a test shortens it.
var subjectsWait = 3 * time.Second

// taintOf is what auditd has about each of subjects, which are workspaces, branches, snapshots or facts (taint.subject, #951).
// A subject that the map lacks is unknown, never clean: auditd was away or too slow, refused, or spoke of another subject.
func (s *server) taintOf(subjects []string) map[string]*audit.SubjectView {
	known := map[string]*audit.SubjectView{}
	by := time.Now().Add(subjectsWait)
	c, err := (&net.Dialer{Deadline: by}).Dial("unix", s.cfg.AuditSocket)
	if err != nil {
		log.Printf("taint.subject: %v", err)
		return known
	}
	defer c.Close()
	c.SetDeadline(by)
	for _, sub := range subjects {
		b, _ := json.Marshal(map[string]string{"type": "taint.subject", "subject": sub})
		var line []byte
		if _, err = c.Write(append(b, '\n')); err == nil {
			line, err = readReply(c)
		}
		if err != nil {
			log.Printf("taint.subject %s: %v", sub, err)
			return known
		}
		var rep audit.Reply
		if json.Unmarshal(line, &rep) != nil || !rep.OK || rep.Subject == nil || rep.Subject.Subject != sub {
			log.Printf("taint.subject %s: no answer: %s %s", sub, rep.Code, rep.Detail)
			continue
		}
		known[sub] = rep.Subject
	}
	return known
}

// agentRow is a row of agent.list: the agent, then the taint of its workspace (#951). The taint stays after active, since
// scripts look for "name":"gt","active":true.
type agentRow struct {
	accounts.Agent
	Taint agentTaint `json:"taint"`
}

// agentTaint: a clean workspace has its epoch alone, an unknown one nothing.
type agentTaint struct {
	State  string `json:"state"`           // tainted, clean or unknown
	Since  int64  `json:"since,omitempty"` // Unix ms
	Source string `json:"source,omitempty"`
	Epoch  *int64 `json:"epoch,omitempty"`
}

func (s *server) agentRows(agents []accounts.Agent) []agentRow {
	subs := make([]string, len(agents))
	for i, a := range agents {
		subs[i] = accounts.WorkspaceSubject(a.Name, a.UID())
	}
	known := s.taintOf(subs)
	rows := make([]agentRow, len(agents))
	for i, a := range agents {
		t := agentTaint{State: "unknown"}
		if v := known[subs[i]]; v != nil {
			t = agentTaint{State: "clean", Since: v.Since, Source: v.Source, Epoch: &v.Epoch}
			if v.Tainted {
				t.State = "tainted"
			}
		}
		rows[i] = agentRow{a, t}
	}
	return rows
}

// clearEvery is how long an agent stays tainted before agentbox status asks for a clear (#959).
const clearEvery = 7 * 24 * time.Hour

// activeRows are the rows of the active agents, or with a name that agent's alone. With none it asks auditd nothing. removed are the
// agents that were removed by then.
func (s *server) activeRows(name string) (rows []agentRow, removed []accounts.Agent, err error) {
	all, err := accounts.List(s.db)
	if err != nil {
		return nil, nil, err
	}
	var active []accounts.Agent
	for _, a := range all {
		if !a.Active {
			removed = append(removed, a)
		} else if name == "" || a.Name == name {
			active = append(active, a)
		}
	}
	if len(active) > 0 {
		rows = s.agentRows(active)
	}
	return rows, removed, nil
}

// taintStatus is agentbox status's taint section (#951): a line for each active agent, or nil on a box with none. rows and err are
// activeRows', which the section memory has too: one answer of auditd's for both.
func (s *server) taintStatus(rows []agentRow, err error) map[string]string {
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	if len(rows) == 0 {
		return nil
	}
	st := map[string]string{}
	for _, r := range rows {
		switch t := r.Taint; t.State {
		case "tainted":
			st[r.Name] = fmt.Sprintf("tainted since %s, source %s; review: agentbox taint review %s",
				time.UnixMilli(t.Since).UTC().Format(time.RFC3339), taintSource(t.Source), r.Name)
			if s.clock().UnixMilli()-t.Since > clearEvery.Milliseconds() {
				st[r.Name] += fmt.Sprintf("\n    clear once a week: agentbox taint review %s; the next Go task then starts with an empty cache", r.Name)
			}
		case "clean":
			st[r.Name] = "clean"
		default:
			st[r.Name] = noAuditd
		}
	}
	return st
}

// leftMost is how many of an agent's tainted branches one answer names, and so how many agentbox taint review AGENT shows in one go. A
// tainted task can push thousands of them, and rootd keeps up to 6.4 MiB of each whose review is open.
const leftMost = 50

// leftIn adds to rep what can still taint the next task of agent (#959), as left: its tainted branches, its own workspace, and the
// workspaces of the other active agents, whose messages reach it. leftMore is the number of its branches that left doesn't name. leftUnknown: agentbox-git or auditd didn't answer for all of
// them, so one can be missing.
func (s *server) leftIn(rep reply, agent string) reply {
	left, others := []string{}, []string(nil)
	branches, unknown := s.taintedBranches(context.Background(), agent)
	if more := len(branches) - leftMost; more > 0 {
		rep["leftMore"], branches = more, branches[:leftMost]
	}
	for _, b := range branches {
		left = append(left, b.Subject)
	}
	all, err := accounts.List(s.db)
	unknown = unknown || err != nil
	for _, r := range s.agentRows(slices.DeleteFunc(all, func(a accounts.Agent) bool { return !a.Active })) {
		switch ws := accounts.WorkspaceSubject(r.Name, r.UID()); {
		case r.Taint.State == "unknown":
			unknown = true
		case r.Taint.State == "tainted" && r.Name == agent:
			left = append(left, ws)
		case r.Taint.State == "tainted":
			others = append(others, ws)
		}
	}
	rep["left"] = append(left, others...)
	if unknown {
		rep["leftUnknown"] = true
	}
	return rep
}

// taintSource is a taint's source as a person reads it: the host that the proxy let through, or the agent whose bus task or
// message it came with. It escapes the source: a peer chose part of it, and nothing in it may start a line or a control of its
// own.
func taintSource(source string) string {
	src, _ := escape.String(source)
	if host, ok := strings.CutPrefix(src, "proxy:"); ok {
		return host
	}
	if p := strings.Split(src, ":"); len(p) == 3 && p[0] == "bus" {
		switch {
		case ids.Is(ids.Task, p[2]):
			return "a bus task of " + p[1] + " (" + p[2] + ")"
		case ids.Is(ids.Message, p[2]):
			return "a message of " + p[1] + " (" + p[2] + ")"
		}
	}
	return src
}
