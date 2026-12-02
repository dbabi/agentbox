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
		line, err := adminLine(map[string]any{"op": "attach.rescan", "name": *agent, "ackRestart": *ack}, "attach rescan")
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
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	req := map[string]any{"op": "agent.attach", "name": *agent, "cli": *cli, "argv": extra, "rows": rows, "cols": cols, "term": os.Getenv("TERM"),
		"ackControlChanges": *ack}
	b, _ := json.Marshal(req)
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := c.Write(append(b, '\n')); err != nil {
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
	var end tail
	if _, err := io.Copy(io.MultiWriter(os.Stdout, &end), r); err != nil {
		return err
	}
	// rootd writes its end line after the session's last byte (#213). shortcut: a rootd that stops before writing it
	// leaves the session's last line last, which can copy AttachClean (tasks stay blocked); frame rootd's lines if that
	// exit status must hold.
	if !bytes.HasSuffix(end, []byte("\r\n"+rootd.AttachClean+"\r\n")) {
		return errors.New("attach: the session failed or tasks stay blocked (agentbox attach status)")
	}
	return nil
}

// tail keeps the last bytes written to it: enough for rootd's end line.
type tail []byte

func (t *tail) Write(p []byte) (int, error) {
	n := len(rootd.AttachClean) + 4
	*t = append(*t, p[max(0, len(p)-n):]...)
	*t = (*t)[max(0, len(*t)-n):]
	return len(p), nil
}
