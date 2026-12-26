package rootd

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/secrets"
)

// secretSchema is each workspace's last credential scan (#104). checked means a task may start without a new scan:
// the last scan found nothing the admin had not acknowledged. A workspace with no row, or checked 0, is scanned again
// before its next task. workspace_canaries is the SHA-256 of every canary a workspace's tasks were given (#289),
// written with the task's registry row and kept after the task: each scan of the workspace counts a copy of one apart,
// as no credential. The workspace subject is never reused (§4.1), so the rows last as long as the workspace.
// secret_scan_key is the box's key, made at the first scan: each hit carries the HMAC of its credential under it, so an
// ack covers that credential (#224), and the stored hits name no credential an offline guess could confirm.
const secretSchema = `
CREATE TABLE IF NOT EXISTS secret_scan(workspace TEXT PRIMARY KEY, agent TEXT NOT NULL, scanned_at INTEGER NOT NULL,
  hits TEXT NOT NULL CHECK(json_valid(hits)), acked TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(acked)),
  checked INTEGER NOT NULL DEFAULT 0 CHECK(checked IN (0,1))) STRICT;
CREATE TABLE IF NOT EXISTS workspace_canaries(workspace TEXT NOT NULL,
  sha256 TEXT NOT NULL CHECK(length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'), PRIMARY KEY(workspace, sha256)) STRICT;
CREATE TABLE IF NOT EXISTS secret_scan_key(id INTEGER PRIMARY KEY CHECK(id = 1), key BLOB NOT NULL CHECK(length(key) = 32)) STRICT;
`

// Block reasons a task.start or task new gets from the credential scan.
const (
	SecretsInWorkspace = "secrets_in_workspace"
	SecretScanFailed   = "secret_scan_failed"
	SecretsAckMismatch = "secrets_ack_mismatch"
	SecretsTooMany     = "secrets_too_many"
)

// errTooManyHits is a report the scan cut off at secrets.MaxHits: files after the last hit were not read.
var errTooManyHits = fmt.Errorf("the scan stopped at %d hits", secrets.MaxHits)

// scanTimeout bounds one scan: task.start runs it within agentboxd's 60 s wait for rootd (a var: a test lowers it).
var scanTimeout = 45 * time.Second

// scanArgv is the transient unit the scan runs in: a sandbox that can read the workspace (CAP_DAC_READ_SEARCH and nothing
// else) but not write it.
func scanArgv(root, exe, ws string) []string {
	return sandboxArgv(root, exe, scanTimeout, []string{"CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
		"BindReadOnlyPaths=" + ws + ":/ws", "MemoryMax=1G"}, "secretscan", "--dir", "/ws", "--stdin")
}

// sandboxArgv is a transient unit that runs exe, the agentbox binary, with args, built like agentbox-depcheck@ (§2): a
// dynamic uid, no network namespace but loopback, a root of only the binary and what props bind, and the capabilities and
// the memory that props name.
func sandboxArgv(root, exe string, limit time.Duration, props []string, args ...string) []string {
	argv := []string{"systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec"}
	for _, p := range append([]string{"DynamicUser=yes", "PrivateNetwork=yes", "NoNewPrivileges=yes", "RootDirectory=" + root, "MountAPIVFS=yes",
		"BindReadOnlyPaths=" + exe + ":/agentbox", "RuntimeMaxSec=" + strconv.Itoa(int(limit.Seconds()))}, props...) {
		argv = append(argv, "-p", p)
	}
	return append(append(argv, "/agentbox"), args...)
}

// sandboxRoot makes root, such a unit's empty root, with what the unit mounts on: the dirs more too. It returns the binary
// that the unit binds there.
func sandboxRoot(root string, more ...string) (exe string, err error) {
	// chmod after mkdir: rootd's UMask=0077 would leave them 0700, and the unit's uid could not enter its own root
	for _, d := range append([]string{"", "var", "proc", "sys", "dev", "tmp", "var/tmp"}, more...) {
		p, mode := filepath.Join(root, d), os.FileMode(0o755)
		if strings.HasSuffix(d, "tmp") {
			mode = 0o777 | os.ModeSticky
		}
		if err := os.MkdirAll(p, 0o755); err != nil {
			return "", err
		}
		if err := os.Chmod(p, mode); err != nil {
			return "", err
		}
	}
	if f, err := os.OpenFile(filepath.Join(root, "agentbox"), os.O_CREATE|os.O_RDONLY, 0o755); err == nil {
		f.Close()
	}
	return os.Executable()
}

// scanInput is the scan unit's stdin (secrets.ReadInput): the box's key, then the canary hashes. On stdin, not argv:
// the key is a secret, and a workspace's tasks can number far more canaries than argv holds.
func scanInput(key []byte, canaries []string) string {
	return hex.EncodeToString(key) + "\n" + strings.Join(canaries, "\n")
}

// runSecretScan runs the scan unit on acct's workspace, with the box's key and the canary hashes on its stdin, and
// checks its report against a strict schema: no unknown field, at most 16 MiB, loopback as its only interface, known
// rules, plain relative paths and a MAC on each hit. It returns the hits and how many canaries the scan counted.
func runSecretScan(control string) func(Account, []byte, []string) ([]secrets.Hit, int, error) {
	return func(acct Account, key []byte, canaries []string) ([]secrets.Hit, int, error) {
		root := filepath.Join(control, "secretscan-root")
		exe, err := sandboxRoot(root, "ws")
		if err != nil {
			return nil, 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout+10*time.Second)
		defer cancel()
		argv := scanArgv(root, exe, acct.Workspace)
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		out, errb := &capped{max: 16 << 20}, &capped{max: 4096}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(scanInput(key, canaries)), out, errb
		t0 := time.Now()
		err = cmd.Run()
		switch took := time.Since(t0); {
		case err != nil && took >= scanTimeout: // RuntimeMaxSec= ended it
			return nil, 0, slowScan(acct.Workspace)
		case err != nil:
			return nil, 0, fmt.Errorf("the scan unit failed: %v: %s", err, bytes.TrimSpace(errb.b))
		}
		if out.over {
			return nil, 0, errors.New("the scan report is over 16 MiB")
		}
		var rep secrets.Report
		dec := json.NewDecoder(bytes.NewReader(out.b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rep); err != nil {
			return nil, 0, fmt.Errorf("the scan report: %v", err)
		}
		if err := checkReport(rep); err != nil {
			return nil, 0, err
		}
		if rep.Stopped != nil {
			return nil, 0, rep.Stopped.Err(acct.Workspace)
		}
		cut := ""
		if rep.Truncated {
			cut = " (cut off, files after them unread)"
		}
		log.Printf("secret scan %s: %d files, %d hits%s, canaries found: %d, in %d ms, netdevs %v", acct.Name, rep.Files, len(rep.Hits), cut,
			rep.Canaries, time.Since(t0).Milliseconds(), rep.Netdevs)
		if rep.Truncated {
			return rep.Hits, rep.Canaries, errTooManyHits
		}
		return rep.Hits, rep.Canaries, nil
	}
}

func checkReport(rep secrets.Report) error {
	if !slices.Equal(rep.Netdevs, []string{"lo"}) {
		return fmt.Errorf("the scan saw network interfaces %q, not only lo: report refused", rep.Netdevs)
	}
	if len(rep.Hits) > secrets.MaxHits {
		return errors.New("the scan report has too many hits")
	}
	if rep.Canaries < 0 {
		return errors.New("the scan report has a negative canary count")
	}
	for _, h := range rep.Hits {
		if _, ok := secrets.Lookup(h.Rule); !ok || h.Line < 1 || h.Path == "" || len(h.Path) > 4096 || path.IsAbs(h.Path) ||
			path.Clean(h.Path) != h.Path || strings.HasPrefix(h.Path, "../") || strings.ContainsFunc(h.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) ||
			!reMAC.MatchString(h.MAC) {
			return fmt.Errorf("the scan report has a bad hit %q", h)
		}
	}
	return nil
}

var reMAC = regexp.MustCompile(`^[0-9a-f]{64}$`)

// scanKey is the box's key for the hits' MACs (#224): made at the first scan and kept in rootd.db, so an ack still
// matches its credential after a restart.
func (t *tasks) scanKey() ([]byte, error) {
	var key []byte
	err := t.db.QueryRow(`SELECT key FROM secret_scan_key`).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		key = make([]byte, secrets.KeyLen)
		rand.Read(key)
		if _, err = t.db.Exec(`INSERT OR IGNORE INTO secret_scan_key(id, key) VALUES(1, ?)`, key); err == nil { // a scan of another workspace may make it first
			err = t.db.QueryRow(`SELECT key FROM secret_scan_key`).Scan(&key)
		}
	}
	return key, err
}

type capped struct {
	b    []byte
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if len(c.b)+len(p) > c.max {
		c.over = true
		p = p[:max(0, c.max-len(c.b))]
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

var _ io.Writer = (*capped)(nil)

type scanState struct {
	hits, acked []secrets.Hit
	checked     bool
}

func (t *tasks) loadScan(ws string) (scanState, bool, error) {
	var h, a string
	var st scanState
	err := t.db.QueryRow(`SELECT hits, acked, checked FROM secret_scan WHERE workspace=?`, ws).Scan(&h, &a, &st.checked)
	if errors.Is(err, sql.ErrNoRows) {
		return st, false, nil
	}
	if err == nil {
		err = errors.Join(json.Unmarshal([]byte(h), &st.hits), json.Unmarshal([]byte(a), &st.acked))
	}
	return st, err == nil, err
}

func (t *tasks) saveScan(acct Account, st scanState) error {
	h, _ := json.Marshal(append([]secrets.Hit{}, st.hits...))
	a, _ := json.Marshal(append([]secrets.Hit{}, st.acked...))
	_, err := t.db.Exec(`INSERT INTO secret_scan(workspace, agent, scanned_at, hits, acked, checked) VALUES(?,?,?,?,?,?)
		ON CONFLICT(workspace) DO UPDATE SET scanned_at=excluded.scanned_at, hits=excluded.hits, acked=excluded.acked, checked=excluded.checked`,
		accounts.WorkspaceSubject(acct.Name, int(acct.UID)), acct.Name, t.now(), string(h), string(a), st.checked)
	return err
}

// covered: every hit is one the admin acknowledged, its MAC included, so another credential at an acked path, rule and
// line is not (#224).
func covered(hits, acked []secrets.Hit) bool {
	for _, h := range hits {
		if !slices.Contains(acked, h) {
			return false
		}
	}
	return true
}

// rescan scans acct's workspace and records it. A scan never marks the workspace checked unless every hit is
// acknowledged, so new hits block the next task; firstTask false (workspace creation, an egress grant) leaves it
// unchecked, since only the scan right before a task counts for that task. A truncated scan never does, and no ack
// covers it: the files it did not read may hold more. The workspace is unchecked from before the scan until a result
// is saved, so a scan that fails, or a rootd that stops mid-scan, leaves the next task to scan again (#208). One scan
// of a workspace runs at a time, so an older one can't save over a newer one's hits (#224). The scan gets the
// workspace's canary hashes and counts each copy of a canary apart, as no hit: rescan returns that count too (#289).
// A task that registers while the scan runs, and copies its canary in at once, is not in those hashes: its copy is a
// hit whose MAC is its canary's, and rescan counts it apart too, while the task lives (#421).
// A scan whose row can't be read or saved still returns its hits, so a grant it refuses names them (#224).
func (t *tasks) rescan(acct Account, ack int, firstTask bool) ([]secrets.Hit, int, reply) {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	mu := t.scanLock(ws)
	mu.Lock()
	defer mu.Unlock()
	if _, err := t.db.Exec(`UPDATE secret_scan SET checked=0 WHERE workspace=?`, ws); err != nil {
		return nil, 0, reply{"ok": false, "reason": SecretScanFailed, "error": err.Error()}
	}
	known, err := t.canaries(ws)
	if err != nil {
		return nil, 0, reply{"ok": false, "reason": SecretScanFailed, "error": "the workspace's canaries: " + err.Error()}
	}
	key, err := t.scanKey()
	if err != nil {
		return nil, 0, reply{"ok": false, "reason": SecretScanFailed, "error": "the scan key: " + err.Error()}
	}
	hits, n, err := t.cfg.SecretScan(acct, key, known)
	capped := errors.Is(err, errTooManyHits)
	if err != nil && !capped {
		why := wayOut(err, acct.Name, "start the task again")
		log.Printf("secret scan %s: %s", acct.Name, why)
		return nil, 0, reply{"ok": false, "reason": SecretScanFailed, "error": "the workspace credential scan failed, so tasks stay blocked: " + why}
	}
	live, err := t.canaryMACs(acct, key)
	if err != nil {
		return nil, 0, reply{"ok": false, "reason": SecretScanFailed, "error": "the workspace's canaries: " + err.Error()}
	}
	before := len(hits)
	hits = slices.DeleteFunc(hits, func(h secrets.Hit) bool { return live[h.MAC] })
	if late := before - len(hits); late > 0 {
		n += late
		log.Printf("secret scan %s: %d hits are canaries of tasks that started during the scan, counted apart", acct.Name, late)
	}
	st, _, err := t.loadScan(ws)
	if err != nil {
		return hits, n, reply{"ok": false, "reason": SecretScanFailed, "error": err.Error()}
	}
	if ack != 0 && !capped {
		if ack != len(hits) {
			return hits, n, reply{"ok": false, "reason": SecretsAckMismatch, "secrets": hits, "canaries": n,
				"error": fmt.Sprintf("--ack-secrets %d, but the scan found %d: %s", ack, len(hits), list(hits))}
		}
		st.acked = hits
	}
	st.hits = hits
	st.checked = firstTask && !capped && covered(hits, st.acked)
	if err := t.saveScan(acct, st); err != nil {
		return hits, n, reply{"ok": false, "reason": SecretScanFailed, "error": err.Error()}
	}
	if capped {
		return hits, n, reply{"ok": false, "reason": SecretsTooMany, "secrets": hits, "canaries": n,
			"error": fmt.Sprintf("the workspace credential scan stopped at %d hits, so it did not read every file and tasks stay blocked; "+
				"--ack-secrets can't acknowledge a partial list: remove credentials until the scan finds fewer: %s", secrets.MaxHits, list(hits))}
	}
	if !covered(hits, st.acked) {
		return hits, n, reply{"ok": false, "reason": SecretsInWorkspace, "secrets": hits, "canaries": n,
			"error": fmt.Sprintf("the workspace holds %d credential(s) a task could use against an allowed host: %s; remove them, "+
				"or acknowledge with agentbox task new --ack-secrets %d", len(hits), list(hits), len(hits))}
	}
	return hits, n, nil
}

// scanLock is ws's lock on its secret_scan row: one rescan, or one grant's drop of its acks, at a time (#224).
func (t *tasks) scanLock(ws string) *sync.Mutex {
	v, _ := t.scans.LoadOrStore(ws, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// canaryMACs is, under the scan key, the MAC a hit of each canary that a live task of acct's workspace holds would
// have (#421). A hit with one of them is the canary itself: an HMAC of anything else matches none.
// shortcut: a token's shape inside such a canary (#881) stays a hit until the next scan, which is given that canary.
func (t *tasks) canaryMACs(acct Account, key []byte) (map[string]bool, error) {
	rows, err := t.db.Query(`SELECT c.canary FROM task_canaries c JOIN task_registry r ON r.task = c.task WHERE r.agent=? AND r.uid=?`,
		acct.Name, acct.UID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out[secrets.Input{Key: key}.MAC([]byte(c))] = true
	}
	return out, rows.Err()
}

// canaries is the SHA-256 of each canary ws's tasks were given (#289), newest first. Past secrets.MaxCanaries the
// oldest are left out, so a copy of one of those is reported again.
func (t *tasks) canaries(ws string) ([]string, error) {
	rows, err := t.db.Query(`SELECT sha256 FROM workspace_canaries WHERE workspace=? ORDER BY rowid DESC LIMIT ?`, ws, secrets.MaxCanaries)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func list(hits []secrets.Hit) string {
	var s []string
	for i, h := range hits {
		if i == 20 {
			s = append(s, fmt.Sprintf("and %d more", len(hits)-i))
			break
		}
		s = append(s, h.String())
	}
	return strings.Join(s, ", ")
}

// secretGate is the check before a task (#104): a workspace that passed its last scan, with every hit acknowledged,
// starts at once; any other is scanned first. ack != 0 is the admin's --ack-secrets: it must equal the hit count.
func (t *tasks) secretGate(acct Account, ack int) reply {
	if t.cfg.SecretScan == nil {
		return nil
	}
	if st, ok, err := t.loadScan(accounts.WorkspaceSubject(acct.Name, int(acct.UID))); err == nil && ok && st.checked && ack == 0 {
		return nil
	}
	_, _, rep := t.rescan(acct, ack, true)
	return rep
}

// lastHits is how many hits of the last credential scan of agent's workspace work against any of hosts: what an agent's
// net.allow_domain binds for its host (#359), and a deploy for the hosts it adds (#747). A workspace with no scan saved
// has none, and so has every one with no scanner.
func (t *tasks) lastHits(agent string, hosts ...string) (int, error) {
	if t.cfg.SecretScan == nil {
		return 0, nil
	}
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		return 0, err
	}
	st, _, err := t.loadScan(accounts.WorkspaceSubject(acct.Name, int(acct.UID)))
	n := 0
	for _, h := range st.hits {
		if slices.ContainsFunc(hosts, func(host string) bool { return secrets.ForHost(h.Rule, host) }) {
			n++
		}
	}
	return n, err
}

// grantScan is the scan at an egress grant for host: every active agent's workspace is scanned again, and the reply
// names each credential that works against host (grantRefusal). Each one blocks that agent's next task until it is
// acknowledged (again, if it was before the grant: dropAcks) or removed. An agent that is gone has no workspace to
// scan; one whose lookup fails is a failed scan. canaries is how many copies of its tasks' canaries each agent's scan
// counted apart (#289).
func (t *tasks) grantScan(agents []string, host string) (matching []map[string]any, failed []string, canaries map[string]int) {
	if t.cfg.SecretScan == nil {
		return nil, nil, nil
	}
	canaries = map[string]int{}
	for _, name := range agents {
		acct, err := t.cfg.Accounts.Lookup(name)
		if errors.Is(err, accounts.ErrNotFound) {
			continue
		}
		if err != nil {
			log.Printf("secret scan %s: %v", name, err)
			failed = append(failed, name)
			continue
		}
		hits, n, rep := t.rescan(acct, 0, false)
		if rep != nil && (rep["reason"] == SecretScanFailed || rep["reason"] == SecretsTooMany) {
			failed = append(failed, name)
		}
		if n > 0 {
			canaries[name] = n
		}
		for _, h := range hits {
			if secrets.ForHost(h.Rule, host) {
				matching = append(matching, map[string]any{"agent": name, "path": h.Path, "line": h.Line, "type": h.Rule})
			}
		}
	}
	return matching, failed, canaries
}

// grantRefusal refuses the egress grant for host while an agent's scan failed, or while the scans found a credential
// that works against host and ack is not their count: the grant reaches running tasks at once (#222). Any ack but 0
// must be the count, so no negative one passes. A refusal for a failed scan names what the scans found too (#224).
func grantRefusal(found []map[string]any, failed []string, ack int, host string) reply {
	switch {
	case len(failed) > 0:
		return reply{"ok": false, "reason": SecretScanFailed, "secretScanFailed": failed, "secrets": found, "error": "nothing changed: the workspace credential scan of " +
			strings.Join(failed, ", ") + " failed, so a task there might use a credential against " + host + "; fix the scan (agentbox task new names its error), then grant again"}
	case ack != 0 && ack != len(found):
		return reply{"ok": false, "reason": SecretsAckMismatch, "secrets": found,
			"error": fmt.Sprintf("nothing changed: --ack-secrets %d, but the scan found %d credential(s) that work against %s", ack, len(found), host)}
	case len(found) > 0 && ack == 0:
		return reply{"ok": false, "reason": SecretsInWorkspace, "secrets": found, "error": "nothing changed: with " + host + " allowed, a task could use " +
			grantWarning(found) + ", and tasks running now would get the host at once; remove them, or grant with --ack-secrets " + strconv.Itoa(len(found))}
	}
	return nil
}

// dropAcks forgets, in each agent's scan, every acknowledged hit that works against host. The admin acked it while host
// was not allowed, so with host allowed it blocks the agent's next task until an --ack-secrets again.
func (t *tasks) dropAcks(agents []string, host string) error {
	if t.cfg.SecretScan == nil {
		return nil
	}
	for _, name := range agents {
		acct, err := t.cfg.Accounts.Lookup(name)
		if errors.Is(err, accounts.ErrNotFound) {
			continue // gone, and its acks with it
		}
		if err == nil {
			err = t.dropAck(acct, host)
		}
		if err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
	}
	return nil
}

// dropAck is dropAcks for one agent, under its workspace's scan lock: a rescan running now read the row before the
// drop, and would save its acks over it (#224).
func (t *tasks) dropAck(acct Account, host string) error {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	mu := t.scanLock(ws)
	mu.Lock()
	defer mu.Unlock()
	st, ok, err := t.loadScan(ws)
	if err != nil {
		return err
	}
	n := len(st.acked)
	st.acked = slices.DeleteFunc(st.acked, func(h secrets.Hit) bool { return secrets.ForHost(h.Rule, host) })
	if !ok || len(st.acked) == n {
		return nil
	}
	st.checked = false
	return t.saveScan(acct, st)
}

// activeAgents is every active agent: the workspaces a grant scans. Without the list there is no scan, so the grant
// is refused.
func (s *server) activeAgents() ([]string, error) {
	all, err := accounts.List(s.reader())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range all {
		if a.Active {
			out = append(out, a.Name)
		}
	}
	return out, nil
}

// grantWarning names, for the admin at the grant, each credential by type and file that the grant lets a task use.
func grantWarning(found []map[string]any) string {
	var s []string
	for _, f := range found {
		s = append(s, fmt.Sprintf("a %s in %s's workspace (%s:%d)", f["type"], f["agent"], f["path"], f["line"]))
	}
	return strings.Join(s, ", ")
}
