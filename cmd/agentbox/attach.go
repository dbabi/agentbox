package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
)

// cmdAttach is the admin side of agent.attach (ARCHITECTURE.md §4.2): rootd runs the session on a PTY it owns and
// relays the filtered output here. status and rescan show and lift the task block the token scan leaves.
func cmdAttach(args []string) error {
	if len(args) > 0 && (args[0] == "login" || args[0] == "logout") {
		return cmdAttachLogin(args)
	}
	if len(args) > 0 && (args[0] == "status" || args[0] == "rescan") {
		fs := flag.NewFlagSet("attach "+args[0], flag.ContinueOnError)
		agent := fs.String("agent", "", "agent name")
		ack := fs.Bool("ack-restart", false, "rescan: lift a clean block although rootd restarted since that attach (check the workspace first)")
		changes := fs.Bool("changes", false, "status: every control path and package the agent's next attach would name, with the digest for each --ack flag")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if args[0] == "status" && *changes {
			if *agent == "" {
				return errors.New("attach status --changes: --agent is required")
			}
			return attachChanges(*agent)
		}
		if args[0] == "status" {
			return adminCall(map[string]any{"op": "attach.status"}, "attach status")
		}
		if *agent == "" {
			return errors.New("attach rescan: --agent is required")
		}
		line, err := adminLineFor(map[string]any{"op": "attach.rescan", "name": *agent, "ackRestart": *ack}, "attach rescan", time.Hour) // it reads the whole workspace
		fmt.Print(printable(string(line)))
		var rep struct {
			Blocked bool `json:"blocked"`
		}
		if err == nil && json.Unmarshal(line, &rep) == nil && rep.Blocked { // rootd answers ok while the block stands (#213)
			err = errors.New("attach rescan: the block stands")
		}
		return err
	}
	var extra []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, extra = args[:i], args[i+1:]
	}
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	agent := fs.String("agent", "", "agent name")
	cli := fs.String("cli", "claude", "claude, codex or bash")
	ack := fs.String("ack-control-changes", "", "accept the workspace and session-home control-path changes an attach refusal listed: pass the digest it printed")
	ackDeps := fs.String("ack-dependency-changes", "", "accept the high-risk changes of installed packages an attach refusal listed: pass the digest it printed")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" {
		return errors.New("attach: --agent is required")
	}
	u8, keys := utf8Term(os.Stdin, os.Stdout) // rootd passes the session's UTF-8 only to a terminal that decodes it (#497)
	c, r, rep, err := openAttach(map[string]any{"op": "agent.attach", "name": *agent, "cli": *cli, "argv": extra, "term": os.Getenv("TERM"),
		"ackControlChanges": *ack, "ackDependencyChanges": *ackDeps, "utf8": u8}, keys, os.Stdin, os.Stdout)
	if err != nil {
		return err
	}
	defer c.Close()
	if rep.WasClean {
		fmt.Fprintf(os.Stderr, "agentbox: this session taints %s's workspace until the next clear\n", *agent)
	}
	in := os.Stdin // read here: the copy below can outlive this call
	restore := rawTerm(in)
	defer restore()
	go func() {
		io.Copy(c, in)
		c.(*net.UnixConn).CloseWrite() // the session keeps running; rootd stops forwarding input
	}()
	// rootd writes its end line after the session's last byte (#213), with the nonce of its reply (#508): a rootd that
	// stops before it leaves the session's last line last, and no copy there carries the nonce
	want := []byte("\r\n" + rootd.AttachClean + rootd.AttachEnd(rep.Nonce))
	end := &tail{n: len(want)}
	if _, err := io.Copy(io.MultiWriter(os.Stdout, end), r); err != nil {
		return err
	}
	// a reply with no nonce, as from a rootd older than #508, frames nothing: a session's line would match want too
	if rep.Nonce == "" || !bytes.HasSuffix(end.b, want) {
		return errors.New("attach: the session failed or tasks stay blocked (agentbox attach status)")
	}
	return nil
}

// attachAnswer is rootd's answer to agent.attach. A refusal has the digest of each check that refused, and with that of the packages the
// report of what changed in them (#453).
type attachAnswer struct {
	OK               bool             `json:"ok"`
	Error            string           `json:"error"`
	Nonce            string           `json:"nonce"`
	WasClean         bool             `json:"wasClean"`
	Digest           string           `json:"digest"`
	DependencyDigest string           `json:"dependencyDigest"`
	Report           depreport.Report `json:"report"`
	Look             string           `json:"look"` // how to see the files of those changes
}

// openAttach asks rootd for the session of req and gives its connection. keys is what the human has typed so far, which rootd holds for the
// session. If changed packages alone are in the way, a human at a terminal sees each high-risk one and types their number. The same
// request then goes again with the digest of that refusal, so a change in between is refused, and shown, again (#453).
func openAttach(req map[string]any, keys []byte, in, out *os.File) (net.Conn, *bufio.Reader, attachAnswer, error) {
	agent := req["name"].(string)
	for {
		req["rows"], req["cols"] = termSize(out)
		c, r, rep, err := askAttach(req, keys)
		if err != nil || rep.OK {
			return c, r, rep, err
		}
		_, _, noIn := render.TermSize(in)
		rows, cols, noOut := render.TermSize(out)
		if rep.Digest != "" || rep.DependencyDigest == "" || noIn != nil || noOut != nil {
			return nil, nil, rep, fmt.Errorf("attach: refused: %s", rep.Error)
		}
		high, notes := rootd.DependencyChanges(rep.Report)
		for i, item := range high {
			high[i] = strconv.Itoa(i+1) + ". " + item
		}
		doc := render.Doc{Header: []string{"high-risk dependency changes in " + agent + "'s workspace since the last accepted state:"}, Fields: high, Footer: notes} // no q skips a field
		if err := render.Pager(out, in, doc, rows, cols); err == io.EOF {
			fmt.Fprintln(out, "no session: the input ended before the list did")
			return nil, nil, rep, exitCode(1)
		} else if err != nil {
			return nil, nil, rep, err
		}
		if rep.Look != "" {
			fmt.Fprintln(out, printable(rep.Look)) // not in the list, whose rows would break the command
		}
		if typed(out, in, []render.Prompt{{Label: "Type the number of high-risk changes to accept them", Want: strconv.Itoa(len(high))}}) != nil {
			fmt.Fprintln(out, "no session: that is not their number")
			return nil, nil, rep, exitCode(1)
		}
		req["ackDependencyChanges"] = rep.DependencyDigest
	}
}

// askAttach sends req and keys on a connection of its own and waits for the answer. The connection stays open for a session alone.
func askAttach(req map[string]any, keys []byte) (net.Conn, *bufio.Reader, attachAnswer, error) {
	var rep attachAnswer
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return nil, nil, rep, err
	}
	defer func() {
		if !rep.OK {
			c.Close()
		}
	}()
	defer saysChecking(req["name"].(string)).Stop()
	c.SetDeadline(time.Now().Add(checkWait))
	if _, err := c.Write(append(encodeLine(req), keys...)); err != nil {
		return nil, nil, rep, err
	}
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return nil, nil, rep, fmt.Errorf("rootd closed the connection: %v", err)
	}
	if json.Unmarshal(line, &rep) != nil {
		rep = attachAnswer{Error: "rootd's answer is not one that this CLI reads"}
	}
	c.SetDeadline(time.Time{})
	return c, r, rep, nil
}

// checkWait bounds the wait for rootd's check of a workspace. Its two comparisons take up to 10 minutes each, and its look at the packages 5.
// Another check of the agent, the looks of other agents and reviews can be ahead of it. A rootd that dies ends the wait at once.
const checkWait = 2 * time.Hour

// saysChecking says what the human waits for, 3 s from now unless it is stopped.
func saysChecking(agent string) *time.Timer {
	return time.AfterFunc(3*time.Second, func() {
		fmt.Fprintf(os.Stderr, "agentbox: rootd is checking %s's workspace, which can take minutes\n", printable(agent))
	})
}

// attachChanges is agentbox attach status --changes: rootd's reply, and on standard error how to see the files of the packages, and the attach
// that accepts all of it.
func attachChanges(agent string) error {
	defer saysChecking(agent).Stop()
	line, err := adminLineFor(map[string]any{"op": "attach.changes", "name": agent}, "attach status --changes", checkWait)
	fmt.Print(printable(string(line)))
	if err != nil {
		return err
	}
	var rep attachAnswer
	if err := json.Unmarshal(line, &rep); err != nil {
		return err
	}
	if rep.Look != "" {
		fmt.Fprintln(os.Stderr, printable(rep.Look))
	}
	next := "agentbox attach --agent " + agent
	if rep.Digest != "" {
		next += " --ack-control-changes=" + rep.Digest
	}
	if rep.DependencyDigest != "" {
		next += " --ack-dependency-changes=" + rep.DependencyDigest
	}
	fmt.Fprintln(os.Stderr, printable(next))
	return nil
}

// tail keeps the last n bytes written to it: enough for rootd's end line.
type tail struct {
	n int
	b []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p[max(0, len(p)-t.n):]...)
	t.b = t.b[max(0, len(t.b)-t.n):]
	return len(p), nil
}
