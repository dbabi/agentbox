package main

import (
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"agentbox/internal/apprun"
)

// cmdAppExec is app-exec, an app container's entrypoint (§4.2): the boundary check, then the image's own command,
// which rootd wrote as its one argument (apprun.Argv). Its exit status on a failed check is 78.
func cmdAppExec(args []string) error {
	if len(args) != 1 {
		return errors.New("app-exec: expected the command rootd wrote")
	}
	os.Exit(apprun.Exec(args[0], apprun.Boundary, apprun.Ready, syscall.Exec))
	return nil
}

// cmdAppShim is app-shim, the shim container's PID 1 (§2.1): the boundary check of the network namespace it joined
// (apprun.ShimBoundary), then in.sock in /in relayed to the app's port. SIGTERM ends it: PID 1 gets no signal it has
// no handler for.
func cmdAppShim(args []string) error {
	fs := flag.NewFlagSet("app-shim", flag.ContinueOnError)
	port := fs.Int("port", 0, "the app's port in its pod")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *port < 1024 || *port > 65535 {
		return errors.New("app-shim: --port must be 1024 to 65535")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sig; os.Exit(0) }()
	os.Exit(apprun.Shim("/in", *port, apprun.ShimBoundary, apprun.Ready))
	return nil
}
