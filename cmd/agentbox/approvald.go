package main

import (
	"flag"
	"fmt"
	"log"

	"agentbox/internal/approvald"
)

// cmdApprovald is agentbox-approvald.service (§5.4 Phone flow, #354): the phone's review page on the one listener PID
// 1 passes, 127.0.0.1:43100, and the relay of its three calls to rootd on approve.sock. It installs the service btrfs
// filter first (§2 Common hardening), and refuses any other socket set.
func cmdApprovald(args []string) error {
	if err := parse(flag.NewFlagSet("approvald", flag.ContinueOnError), args); err != nil {
		return err
	}
	if err := serviceFilter(); err != nil {
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	l, err := approvald.Listener(ls)
	if err != nil {
		return fmt.Errorf("approvald: %w", err)
	}
	log.Printf("approvald: serving the review page on %s", l.Addr())
	return approvald.HTTP(approvald.New(approvald.Sock)).Serve(l)
}
