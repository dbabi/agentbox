package rootd

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/gens"
)

// agentboxdUnit is restarted when agentboxd doesn't take a new policy set: it loads the file at start.
const agentboxdUnit = "agentboxd.service"

// reloadTimeout bounds agentboxd's policy.reload answer; a Load takes milliseconds. A var: tests shorten it.
var reloadTimeout = 5 * time.Second

func (c Config) policyPath() string {
	if c.Policy != "" {
		return c.Policy
	}
	return policy.CustomPath
}

// startPolicy is the start check (§5.2): rootd refuses to start on a custom.cedar that doesn't load, naming the fix.
func startPolicy(path string) (*policy.Set, error) {
	set, err := policy.LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the Cedar policy set does not load, %w (§5.2): %v; %s", ErrRefused, err, policy.Fix(path))
	}
	log.Printf("policy set loaded from %s: %s", path, set)
	return set, nil
}

// policySet is the admin op policy.set{policy}: the whole custom.cedar, "" for Appendix D alone. Load checks the
// candidate first, so a refused one writes nothing and sends no INTENT. Then the INTENT, with policy as {sha256, len};
// after its ACK the file, written atomically (0644, its dir 0755); agentboxd's policy.reload; rootd's own set; RESULT
// with policyDigest. A reload that fails, answers late or names another digest restarts agentboxd, which loads the
// file at start.
func (s *server) policySet(r request) reply {
	if r.Policy == nil {
		return reply{"ok": false, "error": "policy.set needs policy: the whole custom.cedar, empty for Appendix D alone"}
	}
	s.policyMu.Lock() // the file, agentboxd's set and rootd's move together, one policy.set at a time
	defer s.policyMu.Unlock()
	set, err := policy.Load([]byte(*r.Policy))
	if err != nil {
		return reply{"ok": false, "errors": policy.Problems(err), "error": "the policy does not load, so nothing changed"}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "policy.set", "origin": "admin",
		"args": map[string]any{"policy": ops.Hashed(*r.Policy)}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	if err := writeControl(s.cfg.policyPath(), []byte(*r.Policy)); err != nil {
		aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": "failed", "detail": trunc(err.Error(), 1024)})
		if aerr != nil {
			log.Printf("policy.set %s: RESULT not audited: %v", id, aerr)
		}
		return reply{"ok": false, "error": "custom.cedar was not written, so nothing changed: " + err.Error()}
	}
	rep := reply{"ok": true, "policyDigest": set.Digest()}
	if w := s.reloadGate(set.Digest()); w != "" {
		rep["warning"] = w
	}
	s.policy.Store(set)
	log.Printf("policy.set %s: %s", id, set)
	if err := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": "executed", "outputs": map[string]any{"policyDigest": set.Digest()}}); err != nil {
		log.Printf("policy.set %s: RESULT not audited: %v", id, err)
		rep["ok"], rep["error"] = false, "the policy set changed, but its audit RESULT was not ACKed: "+err.Error()
	}
	return rep
}

// writeControl writes a control file atomically, 0644 in a dir 0755: others than root read custom.cedar (agentboxd) and the
// standing text (agentbox procedural show).
func writeControl(p string, b []byte) error {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil { // rootd's umask is 0077
		return err
	}
	// the first policy.set or procedural.set makes the dir: a power cut must not drop it, and the forbids or the text with it
	if err := gens.SyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	return gens.WriteAtomic(p, b, 0o644)
}

// reloadGate has agentboxd load the file just written (policy.reload on svc-gate.sock). One that fails, answers after
// reloadTimeout or gives a digest other than want restarts agentboxd; a failed restart comes back as a warning.
func (s *server) reloadGate(want string) string {
	rep, err := svcCallFor("gate", map[string]any{"call": "policy.reload"}, reloadTimeout)
	var why string
	switch {
	case err != nil:
		why = "failed: " + err.Error()
	case rep["ok"] != true:
		why = fmt.Sprintf("was refused: %v", rep["error"])
	case rep["policyDigest"] != want:
		why = fmt.Sprintf("gave policyDigest %v", rep["policyDigest"])
	default:
		return ""
	}
	log.Printf("policy.set: agentboxd's policy.reload %s; restarting %s, which loads policyDigest %s at start", why, agentboxdUnit, want)
	if err := s.restartUnit(agentboxdUnit, false); err != nil {
		log.Printf("policy.set: %v", err)
		return "agentboxd did not take the new set and its restart failed: " + err.Error() + "; restart " + agentboxdUnit
	}
	return ""
}

// policyCheck is policy.check (read only): the digest of the set in force, and the problems custom.cedar on disk
// would give the next start, a file that loads as another set among them.
func (s *server) policyCheck() reply {
	in := s.policy.Load()
	if in == nil {
		return reply{"ok": false, "error": "no policy set loaded"}
	}
	errs := []string{}
	read := s.readPolicy
	if read == nil {
		read = policy.ReadCustom
	}
	b, err := read(s.cfg.policyPath())
	var set *policy.Set
	if err == nil {
		set, err = policy.Load(b)
	}
	switch {
	case err != nil:
		errs = policy.Problems(err)
	case set.Digest() != in.Digest():
		errs = append(errs, fmt.Sprintf("%s loads as policyDigest %s, not the set in force: policy set --file it, or restore it", s.cfg.policyPath(), set.Digest()))
	}
	return reply{"ok": len(errs) == 0, "policyDigest": in.Digest(), "errors": errs}
}
