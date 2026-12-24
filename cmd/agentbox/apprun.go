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
// which rootd wrote as its one argument (apprun.Argv). Its exit status on a failed check is 78. --egress-listen is the
// shim's, which the command waits for (#750).
func cmdAppExec(args []string) error {
	fs := flag.NewFlagSet("app-exec", flag.ContinueOnError)
	proxy := fs.String("egress-listen", "", "the shim's egress listener, for an app with egress")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		return errors.New("app-exec: expected the command rootd wrote")
	}
	os.Exit(apprun.Exec(fs.Arg(0), *proxy, apprun.Boundary, apprun.Ready, syscall.Exec))
	return nil
}

// cmdAppShim is app-shim, the shim container's PID 1 (§2.1): the boundary check of the network namespace it joined
// (apprun.ShimBoundary), then in.sock in /in relayed to the app's port, and --egress-listen, the app's HTTPS_PROXY, to
// agentbox-proxy's socket --egress for an app with egress (#750). SIGTERM ends it: PID 1 gets no signal it has no
// handler for.
func cmdAppShim(args []string) error {
	fs := flag.NewFlagSet("app-shim", flag.ContinueOnError)
	port := fs.Int("port", 0, "the app's port in its pod")
	var out apprun.Egress
	fs.StringVar(&out.Listen, "egress-listen", "", "the app's HTTPS_PROXY in its pod, for an app with egress")
	fs.StringVar(&out.Sock, "egress", "", "the socket agentbox-proxy binds for the app")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *port < 1024 || *port > 65535 {
		return errors.New("app-shim: --port must be 1024 to 65535")
	}
	if (out.Listen == "") != (out.Sock == "") {
		return errors.New("app-shim: --egress-listen and --egress go together")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sig; os.Exit(0) }()
	os.Exit(apprun.Shim("/in", *port, out, apprun.ShimBoundary, apprun.Ready))
	return nil
}
