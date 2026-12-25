package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// cmdAttachLogin is `agentbox attach login --agent A` and `attach logout` (#370): a person's own Claude login for the
// agent's attach sessions. They get the token from claude setup-token on their own computer, so agentbox takes no part
// in Anthropic's sign-in. It comes from standard input, never from argv.
func cmdAttachLogin(args []string) error {
	fs := flag.NewFlagSet("attach "+args[0], flag.ContinueOnError)
	agent := fs.String("agent", "", "agent name")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *agent == "" {
		return fmt.Errorf("attach %s: --agent is required", args[0])
	}
	req := map[string]any{"op": "attach." + args[0], "name": *agent}
	if args[0] == "login" {
		v, err := readLogin(os.Stdin)
		if err != nil {
			return err
		}
		req["value"] = v
	}
	return adminCall(req, "attach "+args[0])
}

// readLogin reads the token from in, typed or pasted with no echo if in is a terminal. White space is no part of a token,
// and claude setup-token breaks a token that is longer than its terminal is wide, so a paste of it can hold a line break.
func readLogin(in *os.File) (string, error) {
	restore, prompt := noEcho(in)
	defer restore()
	if !prompt {
		b, err := io.ReadAll(io.LimitReader(in, 64<<10))
		return strings.Join(strings.Fields(string(b)), ""), err
	}
	fmt.Fprint(os.Stderr, "the token that claude setup-token printed (not shown): ")
	l, err := bufio.NewReader(in).ReadString('\n')
	if errors.Is(err, io.EOF) { // Ctrl-D: rootd says what it needs
		err = nil
	}
	return strings.Join(strings.Fields(l+string(pasted(in))), ""), err
}
