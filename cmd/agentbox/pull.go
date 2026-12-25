package main

import (
	"errors"
	"flag"
	"fmt"
	"time"

	"agentbox/internal/image/build"
	"agentbox/internal/image/pull"
)

// cmdOsbuildPull is `agentbox osbuild pull --arch A [--test-registry IP:PORT] -- REF`, the one command an osbuild-pull@
// unit runs (#173): the pull into the unit's /tmp/w, which rootd archives and checks. --archives fetches the task
// image's pinned archives in its place (#757). --props prints the unit's properties, one per line, for the gate's probe
// unit.
func cmdOsbuildPull(args []string) error {
	if len(args) == 0 || args[0] != "pull" {
		return errors.New("osbuild: expected pull")
	}
	fs := flag.NewFlagSet("osbuild pull", flag.ContinueOnError)
	arch := fs.String("arch", "", "the box's architecture: amd64 or arm64")
	test := fs.String("test-registry", "", "AGENTBOX_TEST_REGISTRY's <ip>:<port>, the one private address the pull may reach (test boxes)")
	archives := fs.Bool("archives", false, "fetch the task image's pinned archives, which the bound image/task names, and no ref")
	props := fs.Bool("props", false, "print the unit's properties and exit")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if *props {
		for _, p := range pull.Props(*test) {
			fmt.Println(p)
		}
		return nil
	}
	if *archives {
		if fs.NArg() != 0 {
			return errors.New("osbuild pull --archives: no arguments")
		}
		return build.FetchArchives(*arch)
	}
	if fs.NArg() != 1 {
		return errors.New("osbuild pull: expected one ref, <registry>/<repo>[:<tag>]@sha256:<hex>")
	}
	return pull.Run(fs.Arg(0), *arch, *test)
}

// cmdOsbuildImage is an osbuild-image@ unit's command, with no network and its inputs bound under the unit's /tmp:
// `agentbox osbuild image build-task --arch A --base sha256:HEX` makes the task image (#757), and build-workbench
// --closure HEX --base sha256:HEX an agent's workbench image (#758). rootd then checks what it wrote. install-debs is
// the one step of a workbench's build, in its container. --props prints the unit's properties, one per line, for the
// gate's probe unit.
func cmdOsbuildImage(args []string) error {
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch {
	case sub == "install-debs" && len(args) == 2:
		return build.InstallDebs()
	case sub != "build-task" && sub != "build-workbench":
		return errors.New("osbuild image: expected build-task, build-workbench or install-debs")
	}
	fs := flag.NewFlagSet("osbuild image "+sub, flag.ContinueOnError)
	arch := fs.String("arch", "", "build-task: the box's architecture, amd64 or arm64")
	base := fs.String("base", "", "the base's config digest")
	closure := fs.String("closure", "", "build-workbench: the hash of the closure to add")
	props := fs.Bool("props", false, "print the unit's properties and exit")
	if err := parse(fs, args[2:]); err != nil {
		return err
	}
	if *props {
		for _, p := range build.Props() {
			fmt.Println(p)
		}
		return nil
	}
	if sub == "build-workbench" {
		return build.RunWorkbench(*base, *closure)
	}
	return build.Run(*arch, *base)
}

// cmdApp is the admin CLI of apps. app list shows every app on the box, app stop stops one at once, and app remove makes
// its removal, which an approver signs on the laptop (#752). The rest is of the image bases an app build may start FROM
// (#173): app base add REF pulls and checks the base, then lists it; remove REF unlists it, but never the release's own
// base; list shows each base's state.
func cmdApp(args []string) error {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	fs := flag.NewFlagSet("app "+sub, flag.ContinueOnError)
	switch sub {
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "apps.list"}, "app list")
	case "stop", "remove":
		agent, app := fs.String("agent", "", "the agent that has the app"), fs.String("app", "", "the app's name")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *agent == "" || *app == "" {
			return fmt.Errorf("app %s: --agent and --app are required", sub)
		}
		req := map[string]any{"op": "apps." + sub, "args": map[string]any{"agent": *agent, "app": *app}}
		if sub == "remove" {
			return pendingCall(req, "app remove")
		}
		return adminCall(req, "app stop")
	}
	if len(args) < 2 || sub != "base" {
		return errors.New("app: expected list | stop --agent A --app NAME | remove --agent A --app NAME | base add REF | base remove REF | base list")
	}
	switch op := args[1]; op {
	case "add", "remove":
		if len(args) != 3 {
			return fmt.Errorf("app base %s: expected one ref, <registry>/<repo>[:<tag>]@sha256:<hex>", op)
		}
		d := 10 * time.Second
		if op == "add" {
			d = 45 * time.Minute // a pull unit runs up to 20 min, after any pull rootd's hourly check runs
		}
		line, err := adminLineFor(map[string]any{"op": "apps.base." + op, "args": map[string]any{"ref": args[2]}}, "app base "+op, d)
		fmt.Print(printable(string(line)))
		return err
	case "list":
		if len(args) != 2 {
			return errors.New("app base list: no arguments")
		}
		return adminCall(map[string]any{"op": "apps.base.list"}, "app base list")
	}
	return fmt.Errorf("app base: unknown subcommand %q", args[1])
}
