// Command authn is hack/phone-gate.sh's software authenticator (#353, #25), which acts as approvald on approve.sock.
// Run it as uid agentbox-approve. It prints rootd's reply line.
//
//	authn [-alg es256|eddsa] [-bad origin|rpid|uv] [-key FILE] URL
//	authn assert -key FILE [-h H -box BOX] [-origin O] [-count N] [-no-handle] ID
//
// With a registration URL, as agentbox passkey register printed it, it makes the registration a browser and a passkey
// provider would make for it (internal/webauthn/webauthntest) and sends it as passkey.finish. With -key, the
// credential is FILE's, which a first run makes (0600) and keeps with the window's user handle; without, a new one
// each run.
//
// assert approves pending row ID with FILE's credential, as the phone page would: pending.get, then the assertion
// over the H it returned, for its rpId, sent as pending.approve_webauthn with the user handle. -h and -box skip
// pending.get, for a row it would answer not_found: an assertion valid but for the row. -origin sets the client data's
// origin, -count the signature counter, and -no-handle sends no user handle. A pending.get that fails prints its reply
// and exits 1.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"
)

const socket = "/run/agentbox-rootd-approve/approve.sock"

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "assert" {
		err = assert(os.Args[2:])
	} else {
		err = register(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "authn:", err)
		os.Exit(1)
	}
}

// keyFile is a kept credential: its algorithm's name, the seed that makes its key, and the user handle its window gave.
type keyFile struct {
	Alg        string `json:"alg"`
	Seed       string `json:"seed"`
	UserHandle string `json:"userHandle"`
}

var algs = map[string]int64{"es256": webauthn.AlgES256, "eddsa": webauthn.AlgEdDSA}

func (f keyFile) key() (*webauthntest.Key, error) {
	seed, err := hex.DecodeString(f.Seed)
	if algs[f.Alg] == 0 || err != nil || len(seed) != 32 {
		return nil, errors.New("not a key file")
	}
	return webauthntest.KeyFromSeed(algs[f.Alg], seed), nil
}

func readKey(path string) (keyFile, error) {
	var f keyFile
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	return f, err
}

func register(args []string) error {
	fl := flag.NewFlagSet("authn", flag.ContinueOnError)
	alg := fl.String("alg", "es256", "the key: es256 or eddsa")
	bad := fl.String("bad", "", "break one check: origin (the ntfy front's :8443), rpid (the tailnet's parent domain) or uv (no user verification)")
	keep := fl.String("key", "", "the credential's key file, made at the first run")
	if err := fl.Parse(args); err != nil {
		return err
	}
	link := fl.Arg(0)
	rest, ok := strings.CutPrefix(link, "https://")
	box, frag, ok2 := strings.Cut(rest, "/#")
	q, err := url.ParseQuery(frag)
	ch, cerr := base64.RawURLEncoding.DecodeString(q.Get("c"))
	if !ok || !ok2 || err != nil || cerr != nil || q.Get("reg") == "" {
		return fmt.Errorf("not a registration URL: %q", link)
	}
	var k *webauthntest.Key
	switch f, err := readKey(*keep); {
	case *keep == "" && algs[*alg] != 0:
		k = webauthntest.NewKey(algs[*alg])
	case *keep != "" && errors.Is(err, fs.ErrNotExist) && algs[*alg] != 0:
		seed := make([]byte, 32)
		rand.Read(seed)
		b, _ := json.Marshal(keyFile{Alg: *alg, Seed: hex.EncodeToString(seed), UserHandle: q.Get("u")})
		if err := os.WriteFile(*keep, b, 0o600); err != nil {
			return err
		}
		k = webauthntest.KeyFromSeed(algs[*alg], seed)
	case *keep != "" && err == nil:
		if k, err = f.key(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("no algorithm %q, or no key file %s: %v", *alg, *keep, err)
	}
	r := k.Register(box, ch)
	switch *bad {
	case "":
	case "origin":
		r.Set("origin", "https://"+box+":8443")
	case "rpid":
		_, r.RPID, _ = strings.Cut(box, ".")
	case "uv":
		r.Flags &^= webauthn.FlagUV
	default:
		return fmt.Errorf("no check %q to break", *bad)
	}
	cd, att := r.Encode()
	rep, err := call(map[string]any{"op": "passkey.finish", "regId": q.Get("reg"), "response": map[string]any{
		"clientDataJSON": b64(cd), "attestationObject": b64(att)}})
	if err != nil {
		return err
	}
	_, err = os.Stdout.WriteString(rep)
	return err
}

func assert(args []string) error {
	fl := flag.NewFlagSet("authn assert", flag.ContinueOnError)
	keep := fl.String("key", "", "the credential's key file")
	h := fl.String("h", "", "the row's H, with -box: no pending.get")
	box := fl.String("box", "", "the box's name, with -h")
	origin := fl.String("origin", "", "the client data's origin, instead of https://<box>")
	count := fl.Uint("count", 0, "the signature counter")
	noHandle := fl.Bool("no-handle", false, "send no user handle")
	if err := fl.Parse(args); err != nil {
		return err
	}
	id := fl.Arg(0)
	f, err := readKey(*keep)
	if err != nil {
		return err
	}
	k, err := f.key()
	if err != nil {
		return err
	}
	if *h == "" {
		line, err := call(map[string]any{"op": "pending.get", "id": id})
		if err != nil {
			return err
		}
		var r struct {
			OK   bool   `json:"ok"`
			H    string `json:"h"`
			RPID string `json:"rpId"`
		}
		if json.Unmarshal([]byte(line), &r) != nil || !r.OK {
			os.Stdout.WriteString(line)
			os.Exit(1)
		}
		*h, *box = r.H, r.RPID
	}
	ch, err := hex.DecodeString(*h)
	if err != nil || len(ch) != 32 || *box == "" {
		return errors.New("no H and box for the assertion")
	}
	a := k.Assert(*box, ch)
	if *origin != "" {
		a.Set("origin", *origin)
	}
	a.SignCount = uint32(*count)
	cd, ad, sig := a.Encode()
	as := map[string]any{"credentialId": b64(k.CredID), "authenticatorData": b64(ad), "clientDataJSON": b64(cd), "signature": b64(sig)}
	if !*noHandle && f.UserHandle != "" {
		as["userHandle"] = f.UserHandle
	}
	rep, err := call(map[string]any{"op": "pending.approve_webauthn", "id": id, "assertion": as})
	if err != nil {
		return err
	}
	_, err = os.Stdout.WriteString(rep)
	return err
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// call sends one line on approve.sock and returns rootd's reply line.
func call(m map[string]any) (string, error) {
	line, _ := json.Marshal(m)
	c, err := net.DialTimeout("unix", socket, 10*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(append(line, '\n')); err != nil {
		return "", err
	}
	return bufio.NewReader(c).ReadString('\n')
}
