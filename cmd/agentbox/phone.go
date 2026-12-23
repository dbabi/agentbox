package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"agentbox/internal/ntfy"
)

// cmdPhone is `agentbox phone setup [--rotate-token]` and `agentbox phone status` (ARCHITECTURE.md §5.4, #344), over
// rootd-admin.sock: rootd alone writes and checks the Tailscale serve config.
func cmdPhone(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("phone: expected setup or status\n%s", usage)
	}
	fs := flag.NewFlagSet("phone "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "setup":
		rotate := fs.Bool("rotate-token", false, "give the phone a new ntfy token; the old one stops working")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req := map[string]any{"op": "phone.setup"}
		if *rotate {
			req["rotateToken"] = true
		}
		line, err := adminLineFor(req, "phone setup", 5*time.Minute)
		if err != nil {
			fmt.Print(printable(string(line)))
			return err
		}
		var rep struct{ Box, Server, Topic, Token, Tainted, Apps string }
		if json.Unmarshal(line, &rep) != nil || !ntfy.BoxOK(rep.Box) || !ntfy.TokenOK(rep.Token) || rep.Topic == "" {
			return errors.New("phone setup: rootd's reply has no box, topic or token")
		}
		fmt.Printf("phone setup: %s is ready for the phone.\nIn the ntfy app, add the server %s with the access token below, then subscribe to the topic below.\n"+
			"server: %s\ntopic:  %s\ntoken:  %s\nKeep the token and the topic private: together they read every alert. agentbox phone setup --rotate-token replaces the token.\n",
			rep.Box, rep.Server, printable(rep.Server), printable(rep.Topic), printable(rep.Token))
		if rep.Tainted != "" {
			// #646: a page that was served on the box's name may have left a service worker in the phone's browser
			fmt.Printf("Before you approve on the phone, clear the website data of https://%s in its browser: content other than approvald's "+
				"was served there (%s), and a service worker it left could show you anything.\n", rep.Box, printable(rep.Tainted))
		}
		if rep.Apps != "" {
			fmt.Printf("Not every app is served as its approval says: %s\n", printable(rep.Apps)) // the phone path is ready all the same (#749)
		}
		return nil
	case "status":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		line, err := adminLineFor(map[string]any{"op": "phone.status"}, "phone status", time.Minute)
		fmt.Print(printable(string(line)))
		if err != nil {
			return err
		}
		var rep struct{ State, Reason string }
		if json.Unmarshal(line, &rep) != nil || rep.State == "bad" {
			return fmt.Errorf("phone status: bad (%s): phone approvals are refused, CLI approvals still work", printable(rep.Reason))
		}
		return nil
	}
	return fmt.Errorf("phone: unknown subcommand %q", args[0])
}

// phoneHealth is agentbox os health's phone check (§3.3: Tailscale and its serve config): rootd's phone.status. A bad
// check is unhealthy, and so is one that did not run.
func phoneHealth() []string {
	line, err := adminLineFor(map[string]any{"op": "phone.status"}, "phone status", 30*time.Second)
	var rep struct{ State, Reason, Detail string }
	if err == nil {
		err = json.Unmarshal(line, &rep)
	}
	switch {
	case err != nil:
		return []string{fmt.Sprintf("phone: the Tailscale serve check did not run: %v %s", err, bytes.TrimSpace(line))}
	case rep.State == "bad":
		return []string{"phone: the Tailscale serve config failed its check (" + rep.Reason + "): " + rep.Detail + "; phone approvals are refused"}
	}
	return nil
}

// cmdNtfy is phone setup's ntfy step, which rootd runs in a transient unit: `agentbox ntfy phone --box B
// [--rotate-token]` as root, which prints the alert topic and the phone user's token, and `agentbox ntfy phone-db
// [--rotate-token]` as _ntfy with the topic on stdin, which prints the token. Their stdout goes to rootd alone.
func cmdNtfy(args []string) error {
	if len(args) == 0 || args[0] != "phone" && args[0] != "phone-db" {
		return errors.New("ntfy: expected phone or phone-db (rootd's phone.setup runs them)")
	}
	fs := flag.NewFlagSet("ntfy "+args[0], flag.ContinueOnError)
	rotate := fs.Bool("rotate-token", false, "replace the phone user's tokens")
	box := new(string)
	if args[0] == "phone" {
		box = fs.String("box", "", "the box's tailnet name, <name>.<tailnet>.ts.net")
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if args[0] == "phone" {
		topic, tok, err := ntfy.SetupPhone(*box, *rotate)
		if err != nil {
			return err
		}
		fmt.Printf("%s\n%s\n", topic, tok)
		return nil
	}
	topic, err := bufio.NewReader(io.LimitReader(os.Stdin, 128)).ReadString('\n')
	if err != nil {
		return errors.New("ntfy phone-db: no alert topic on stdin")
	}
	tok, err := ntfy.PhoneDB(ntfy.AuthFile, strings.TrimSpace(topic), *rotate)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}
