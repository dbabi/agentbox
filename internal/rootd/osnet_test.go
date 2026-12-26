package rootd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"agentbox/internal/rootd/gens"
)

// TestReadNet: DNS counts when resolved gives an address for security.ubuntu.com within the wait, from DNS and not from
// its cache (#741), and Tailscale counts when tailscaled says Running. An answer that is late, an error or a hook's is
// none, and so is a tailscale that is not installed, fails, is logged out or prints no status.
func TestReadNet(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rn") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	saved := netDNSWait
	t.Cleanup(func() { netDNSWait = saved; os.RemoveAll(dir) })
	const addr = `{"parameters":{"addresses":[{"family":2,"address":[91,189,91,83]}],"flags":%}}`
	reply := func(flags string) string { return string(bytes.Replace([]byte(addr), []byte("%"), []byte(flags), 1)) }
	running := func(args ...string) ([]byte, error) {
		if !slices.Equal(args, []string{"status", "--json", "--peers=false"}) {
			t.Errorf("tailscale %q", args)
		}
		return []byte(`{"BackendState":"Running","Self":null}`), nil
	}
	says := func(out string, err error) func(...string) ([]byte, error) {
		return func(...string) ([]byte, error) { return []byte(out), err }
	}
	for i, tc := range []struct {
		name  string
		reply string // "" holds the connection open and never answers
		cli   func(args ...string) ([]byte, error)
		want  gens.Net
	}{
		{"both", reply("8388609"), running, gens.Net{DNS: true, Tailscale: true}},
		{"DNS never answers", "", running, gens.Net{Tailscale: true}},
		{"no name servers", `{"error":"io.systemd.Resolve.NoNameServers","parameters":{}}`, running, gens.Net{Tailscale: true}},
		{"no such name", `{"error":"io.systemd.Resolve.DNSError","parameters":{"rcode":3}}`, running, gens.Net{Tailscale: true}},
		{"a hook answers", reply("142606337"), running, gens.Net{Tailscale: true}},
		{"no tailscale installed", reply("1"), says("", os.ErrNotExist), gens.Net{DNS: true}},
		{"tailscaled does not run", reply("1"), says("", errors.New("exit status 1")), gens.Net{DNS: true}},
		{"logged out", reply("1"), says(`{"BackendState":"NeedsLogin"}`, nil), gens.Net{DNS: true}},
		{"no status", reply("1"), says(`{}`, nil), gens.Net{DNS: true}},
		{"two values", reply("1"), says(`{"BackendState":"Running"}{}`, nil), gens.Net{DNS: true}},
	} {
		netDNSWait = time.Hour // a loaded host may answer late, and only a missing answer is to run out
		if tc.reply == "" {
			netDNSWait = 100 * time.Millisecond
		}
		sock := filepath.Join(dir, string(rune('a'+i)))
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		asked := make(chan []byte, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			r := bufio.NewReader(c)
			b, _ := r.ReadBytes(0)
			asked <- b
			if tc.reply != "" {
				c.Write(append([]byte(tc.reply), 0))
			}
			r.ReadByte() // until the caller hangs up
		}()
		// the route is the host's own, which gens' TestDefaultRoute checks
		got := readNet(sock, tc.cli)
		if got.Route = false; got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		l.Close()
		if tc.reply == "" {
			continue // the question may not have left in the short wait
		}
		var q struct {
			Method     string
			Parameters struct {
				Name  string
				Flags int
			}
		}
		if err := json.Unmarshal(bytes.TrimSuffix(<-asked, []byte{0}), &q); err != nil || q.Method != "io.systemd.Resolve.ResolveHostname" ||
			q.Parameters.Name != "security.ubuntu.com" || q.Parameters.Flags != 1|1<<8|1<<11|1<<12|1<<13 {
			t.Errorf("%s: asked %+v (%v), want an answer from DNS and never the cache", tc.name, q, err)
		}
	}
	// no resolved
	if got := readNet(filepath.Join(dir, "none"), running); got.DNS {
		t.Error("a DNS answer with no resolved")
	}
}
