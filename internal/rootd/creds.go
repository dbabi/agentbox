package rootd

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/resolve"
)

// The brokers' credentials (#108, ARCHITECTURE.md §4.3): secret.set encrypts each value with systemd-creds into
// CredStore/<svc>/<name>, and only that service's unit loads it, with LoadCredentialEncrypted=, into its own
// non-swappable /run/credentials dir that no other uid can read. A unit loads a credential only at start, so a new
// value restarts the unit that owns the name.
const CredStore = "/var/lib/agentbox/control/credstore.encrypted"

// Credentials are the names secret.set takes, and the service that owns each. Every broker unit's
// LoadCredentialEncrypted= lines name exactly its own (systemd/agentbox-keys.service, systemd/agentbox-git.service).
var Credentials = map[string]string{"anthropic-api-key": "keys", "openai-api-key": "keys", "github-token": "git"}

// credHosts are the hosts that each credential is for. Its service can't use the value before service.list names them (§6.2).
var credHosts = map[string][]string{"anthropic-api-key": {"api.anthropic.com:443"}, "openai-api-key": {"api.openai.com:443"},
	"github-token": {"github.com:443", "api.github.com:443"}}

// unlisted are the hosts of the credential name that its service svc may not reach yet, so that secret set can name the next
// command (#1131). With lists that don't load it is none: the service's own refusal says more then.
func (s *server) unlisted(svc, name string) []string {
	l, err := resolve.LoadLists(s.cfg.EgressDir)
	if err != nil {
		log.Printf("secret.set %s: the egress lists: %v", name, err)
		return nil
	}
	return slices.DeleteFunc(slices.Clone(credHosts[name]), func(h string) bool {
		e, err := resolve.ParseEntry(h)
		return err != nil || l.Allowed(svc, "", e)
	})
}

// MaxSecret is the longest value secret.set takes: vendor keys and GitHub tokens are a few hundred bytes.
const MaxSecret = 4096

// credKeyArgs is the systemd-creds key for this box: the TPM2 with an empty PCR list in the tpm2 modes, which the
// LUKS root's /etc/crypttab marks, so the credential survives kernel, firmware and generation changes on the same
// machine; the host key in none mode. The host key sits next to the root file system it encrypts for, so in none mode
// the encryption only obfuscates the stored value (docs/wiki/Security-Model.md).
func credKeyArgs(crypttab string) []string {
	b, _ := os.ReadFile(crypttab)
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return []string{"--with-key=tpm2", "--tpm2-pcrs="}
		}
	}
	return []string{"--with-key=host"}
}

// encryptArgs is systemd-creds' argv for name: the value comes on stdin and the ciphertext goes to stdout, so rootd
// stores it itself, durably (writeCred). --name= embeds the name, as an output file name would.
func encryptArgs(name, crypttab string) []string {
	return append(append([]string{"encrypt", "--name=" + name}, credKeyArgs(crypttab)...), "-", "-")
}

// encryptCred is systemd-creds encrypt with the value on stdin, never in argv or the environment (#108).
func encryptCred(name, value string) ([]byte, error) {
	cmd := exec.Command("systemd-creds", encryptArgs(name, "/etc/crypttab")...)
	cmd.Stdin = strings.NewReader(value)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil && len(bytes.TrimSpace(out)) == 0 {
		err = errors.New("no ciphertext")
	}
	if err != nil {
		return nil, fmt.Errorf("systemd-creds encrypt %s: %v: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// decryptArgs is systemd-creds' argv to check the credential stored at path: the plaintext goes to /dev/null, never
// into rootd.
func decryptArgs(name, path string) []string {
	return []string{"decrypt", "--name=" + name, path, "/dev/null"}
}

// decryptCred reports whether the stored credential still decrypts with this box's key (F3.2).
func decryptCred(name, path string) error {
	cmd := exec.Command("systemd-creds", decryptArgs(name, path)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd-creds decrypt %s: %v: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}

func (s *server) decrypt(name, path string) error {
	if s.cfg.Decrypt != nil {
		return s.cfg.Decrypt(name, path)
	}
	return decryptCred(name, path)
}

func (s *server) credStore() string {
	if s.cfg.CredStore != "" {
		return s.cfg.CredStore
	}
	return CredStore
}

func (s *server) encrypt(name, value string) ([]byte, error) {
	if s.cfg.Encrypt != nil {
		return s.cfg.Encrypt(name, value)
	}
	return encryptCred(name, value)
}

// writeCred stores value for name, encrypted, with gens.WriteAtomic: a temp file of its own, fsynced, renamed over the
// old one, then the dir fsynced. So the unit never loads a half-written credential, and a power cut leaves the old
// one or the new one (btrfs can commit a rename before data nobody synced). The caller holds credMu.
func (s *server) writeCred(name, value string) error {
	dir := filepath.Join(s.credStore(), Credentials[name])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := s.encrypt(name, value)
	if err != nil {
		return err
	}
	return gens.WriteAtomic(filepath.Join(dir, name), b, 0o600)
}

// ensureCreds gives every credential an encrypted empty value until secret.set stores one, so each broker unit's
// LoadCredentialEncrypted= finds its file and the unit starts; a broker answers a request that needs the missing
// value with its own typed denial (keys: KEYS_UPSTREAM{auth}).
func (s *server) ensureCreds() {
	s.credMu.Lock()
	defer s.credMu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(Credentials)) {
		if _, err := os.Stat(filepath.Join(s.credStore(), Credentials[name], name)); errors.Is(err, os.ErrNotExist) {
			if err := s.writeCred(name, ""); err != nil {
				log.Printf("credential %s: no placeholder: %v; agentbox-%s won't start until secret.set stores it", name, err, Credentials[name])
			}
		}
	}
}

// checkCreds is rootd's start check of the stored credentials (F3.2, §11): a value sealed to a TPM that was cleared or
// replaced since (a new mainboard) no longer decrypts, so its broker unit fails at every start. rootd keeps the file,
// which only a new secret.set (or the admin) replaces, and alerts with that remedy.
func (s *server) checkCreds() {
	s.credMu.Lock()
	var bad []string
	for _, name := range slices.Sorted(maps.Keys(Credentials)) {
		p := filepath.Join(s.credStore(), Credentials[name], name)
		if _, err := os.Stat(p); err != nil {
			continue // ensureCreds wrote it, or logged why not
		}
		if err := s.decrypt(name, p); err != nil {
			log.Printf("credential %s: %v", name, err)
			bad = append(bad, name)
		}
	}
	s.credMu.Unlock()
	if len(bad) == 0 {
		log.Printf("credentials: every stored one decrypts")
	}
	for _, name := range bad {
		svc := Credentials[name]
		msg := fmt.Sprintf("%s no longer decrypts (a cleared TPM or a new mainboard), so agentbox-%s fails at every start. "+
			"Set it again: agentbox secret set --name %s. For one you don't use, delete %s and restart agentbox-rootd.",
			name, svc, name, filepath.Join(s.credStore(), svc, name))
		log.Printf("ALERT credential %s", msg)
		if err := s.audit(map[string]any{"type": "ALERT", "reason": "credential_undecryptable", "credential": name}); err != nil {
			log.Printf("credential %s: ALERT not audited: %v", name, err)
		}
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: credentials", msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}
}

func (s *server) restartUnit(unit string, ifRunning bool) error {
	if s.cfg.Restart != nil {
		return s.cfg.Restart(unit, ifRunning)
	}
	verb := "restart"
	if ifRunning {
		verb = "try-restart" // a stopped broker stays stopped; it loads the new value when it starts
	}
	if out, err := exec.Command("systemctl", verb, unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s %s: %v: %s", verb, unit, err, bytes.TrimSpace(out))
	}
	return nil
}

// secretSet is the admin op secret.set{name, value} (§4.3, #108): INTENT with the name only (the value is drop-class,
// so it never reaches audit), the encrypted credential, a restart of the unit that owns the name, RESULT. Nothing
// logs the value, and no reply echoes it.
func (s *server) secretSet(r request) reply {
	svc, ok := Credentials[r.Name]
	if !ok || r.Value == nil {
		return reply{"ok": false, "error": "secret.set needs a name this box knows (" + strings.Join(slices.Sorted(maps.Keys(Credentials)), ", ") + ") and a value"}
	}
	if v := *r.Value; v == "" || len(v) > MaxSecret || strings.ContainsAny(v, "\x00\r\n") {
		return reply{"ok": false, "error": fmt.Sprintf("secret.set: the value must be 1 to %d bytes on one line", MaxSecret)}
	}
	// reconcile reads the token's own user (GET /user), which an installation token can't, and it expires in 1 h (F1.59);
	// trimmed as agentbox-git reads it
	if r.Name == "github-token" && strings.HasPrefix(strings.TrimSpace(*r.Value), "ghs_") {
		return reply{"ok": false, "error": "secret.set: github-token takes a personal access token, not a GitHub App installation token (ghs_): one expires after 1 h and can't read its own user"}
	}
	// a person's own login is for their attach sessions: as the box's key it would run tasks (#370)
	if r.Name == "anthropic-api-key" && strings.HasPrefix(strings.TrimSpace(*r.Value), keys.LoginPrefix) {
		return reply{"ok": false, "error": "secret.set: anthropic-api-key takes an API key, not a Claude login (" + keys.LoginPrefix + "...): agentbox attach login saves one for an agent's attach sessions"}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "secret.set", "origin": "admin",
		"args": map[string]string{"name": r.Name}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	// one secret.set at a time, through its restart: the unit loads the value this call stored, which its reply reports
	s.credMu.Lock()
	err := s.writeCred(r.Name, *r.Value)
	stored, restarted := err == nil, false
	if stored {
		if rerr := s.restartUnit("agentbox-"+svc+".service", true); rerr != nil {
			// the new value is in the store, so the unit's next start loads it; until then it runs the old one
			err = fmt.Errorf("stored; agentbox-%s did not restart and still runs the old value: %v", svc, rerr)
		} else {
			restarted = true
		}
	}
	s.credMu.Unlock()
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	// auditd takes only the fixed RESULT keys, so the detail is what says the unit did not restart
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail, "changed": stored})
	if err != nil {
		return reply{"ok": false, "error": err.Error(), "changed": stored, "restarted": false}
	}
	log.Printf("secret.set %s: stored for agentbox-%s, which restarted", r.Name, svc)
	if aerr != nil {
		return reply{"ok": false, "error": "the secret changed, but the audit RESULT was not ACKed: " + aerr.Error()}
	}
	rep := reply{"ok": true, "service": "agentbox-" + svc, "restarted": restarted}
	if hosts := s.unlisted(svc, r.Name); len(hosts) > 0 {
		rep["unlisted"] = hosts
	}
	return rep
}
