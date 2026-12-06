// Command authn is hack/phone-gate.sh's software authenticator (#353): it takes the registration URL that agentbox
// passkey register printed, makes the registration a browser and a passkey provider would make for it
// (internal/webauthn/webauthntest), and sends it as passkey.finish on approve.sock, as approvald would. It prints
// rootd's reply line. Run it as uid agentbox-approve.
//
//	authn [-alg es256|eddsa] [-bad origin|rpid|uv] URL
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"
)

func main() {
	alg := flag.String("alg", "es256", "the key: es256 or eddsa")
	bad := flag.String("bad", "", "break one check: origin (the ntfy front's :8443), rpid (the tailnet's parent domain) or uv (no user verification)")
	sock := flag.String("socket", "/run/agentbox-rootd-approve/approve.sock", "approve.sock")
	flag.Parse()
	if err := run(*alg, *bad, *sock, flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "authn:", err)
		os.Exit(1)
	}
}

func run(alg, bad, sock, link string) error {
	rest, ok := strings.CutPrefix(link, "https://")
	box, frag, ok2 := strings.Cut(rest, "/#")
	q, err := url.ParseQuery(frag)
	ch, cerr := base64.RawURLEncoding.DecodeString(q.Get("c"))
	if !ok || !ok2 || err != nil || cerr != nil || q.Get("reg") == "" {
		return fmt.Errorf("not a registration URL: %q", link)
	}
	a := map[string]int64{"es256": webauthn.AlgES256, "eddsa": webauthn.AlgEdDSA}[alg]
	if a == 0 {
		return fmt.Errorf("no algorithm %q", alg)
	}
	r := webauthntest.NewKey(a).Register(box, ch)
	switch bad {
	case "":
	case "origin":
		r.Set("origin", "https://"+box+":8443")
	case "rpid":
		_, r.RPID, _ = strings.Cut(box, ".")
	case "uv":
		r.Flags &^= webauthn.FlagUV
	default:
		return fmt.Errorf("no check %q to break", bad)
	}
	cd, att := r.Encode()
	line, _ := json.Marshal(map[string]any{"op": "passkey.finish", "regId": q.Get("reg"), "response": map[string]any{
		"clientDataJSON": base64.RawURLEncoding.EncodeToString(cd), "attestationObject": base64.RawURLEncoding.EncodeToString(att)}})
	c, err := net.DialTimeout("unix", sock, 10*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(append(line, '\n')); err != nil {
		return err
	}
	rep, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	_, err = os.Stdout.WriteString(rep)
	return err
}
