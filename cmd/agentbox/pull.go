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

// cmdOsbuildImage is `agentbox osbuild image build-task --arch A --base sha256:HEX`, the one command an osbuild-image@
// unit runs (#757): the task image from the inputs bound under the unit's /tmp, with no network, which rootd then checks.
// --props prints the unit's properties, one per line, for the gate's probe unit.
func cmdOsbuildImage(args []string) error {
	if len(args) < 2 || args[1] != "build-task" {
		return errors.New("osbuild image: expected build-task")
	}
	fs := flag.NewFlagSet("osbuild image build-task", flag.ContinueOnError)
	arch := fs.String("arch", "", "the box's architecture: amd64 or arm64")
	base := fs.String("base", "", "the base's config digest")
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
	return build.Run(*arch, *base)
}

// cmdApp is the admin CLI of the image bases an app build may start FROM (#173): app base add REF pulls and checks
// the base, then lists it; remove REF unlists it, but never the release's own base; list shows each base's state.
func cmdApp(args []string) error {
	if len(args) < 2 || args[0] != "base" {
		return errors.New("app: expected base add REF | base remove REF | base list")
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
