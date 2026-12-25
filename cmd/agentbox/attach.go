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
	"time"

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
		changes := fs.Bool("changes", false, "status: every control path the agent's next attach would name, with the digest for --ack-control-changes")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if args[0] == "status" && *changes {
			if *agent == "" {
				return errors.New("attach status --changes: --agent is required")
			}
			return adminCall(map[string]any{"op": "attach.changes", "name": *agent}, "attach status --changes")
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
	if err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" {
		return errors.New("attach: --agent is required")
	}
	rows, cols := termSize(os.Stdout)
	u8, typed := utf8Term(os.Stdin, os.Stdout) // rootd passes the session's UTF-8 only to a terminal that decodes it (#497)
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	req := map[string]any{"op": "agent.attach", "name": *agent, "cli": *cli, "argv": extra, "rows": rows, "cols": cols, "term": os.Getenv("TERM"),
		"ackControlChanges": *ack, "utf8": u8}
	b, _ := json.Marshal(req)
	// the control-path check can take a few minutes (#920)
	c.SetDeadline(time.Now().Add(5 * time.Minute))
	if _, err := c.Write(append(append(b, '\n'), typed...)); err != nil { // typed: rootd holds it for the session
		return err
	}
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("rootd closed the connection: %v", err)
	}
	var rep struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Nonce string `json:"nonce"`
	}
	if json.Unmarshal(line, &rep) != nil || !rep.OK {
		return fmt.Errorf("attach: refused: %s", rep.Error)
	}
	c.SetDeadline(time.Time{})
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
