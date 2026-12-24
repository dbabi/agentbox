package rootd

import (
	"context"
	"time"

	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/resolve"
)

// netHost is the name the network check asks DNS for: Ubuntu's security archive, which every box needs for its updates.
const netHost = "security.ubuntu.com"

// netDNSWait is how long DNS has to answer. A var, so a test need not wait it out.
var netDNSWait = 5 * time.Second

// ReadNet reads what the network gives the running generation (§3.3, #741): rootd reads the base's before it arms a
// trial, and health the trial's. Both read the installed tailscale and never AGENTBOX_TEST_TAILSCALE's stand-in, which
// rootd alone knows of, so the two reads differ only when the generations do.
func ReadNet() gens.Net {
	return readNet(resolve.ResolvedSocket, func(args ...string) ([]byte, error) { return tailscale(TailscaleCLI, tsTimeout, args...) })
}

func readNet(resolved string, cli func(args ...string) ([]byte, error)) gens.Net {
	return gens.ReadNet(func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), netDNSWait)
		defer cancel()
		_, err := resolve.Varlink{Path: resolved, Fresh: true}.ResolveHostname(ctx, netHost)
		return err == nil
	}, func() bool {
		var st tsStatus
		b, err := cli("status", "--json", "--peers=false")
		return err == nil && decodeTS(b, &st) == nil && st.BackendState == "Running"
	})
}
