package rootd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/appspec"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/wsfs"
)

// app.deploy's bind (ARCHITECTURE.md §5.2, §5.3, #747): rootd copies the context from the task's workspace into the
// ticket's staging dir, parses agentbox-app.json and the Containerfile from that copy only, and stores it in CAS as
// cas/ctx/<casDigest>, so P binds exactly the bytes the build gets, whatever the agent writes later. The build is #748's.

// The context walk's caps beside deploy.ctx_max_bytes, and how long the bind may take after receipt: agentboxd waits
// ops.OpWait (60 s) for the reply.
const (
	bindDeadline = 50 * time.Second
	chargeChunk  = 8 << 20 // the walk charges its files' bytes a chunk at a time, so a big context takes few transactions
)

// ctxEntries and ctxDepth are vars: tests lower them.
var ctxEntries, ctxDepth = 65536, 64

// appDeploy is app.deploy's executor. Until #748 lands its effect refuses with EFFECT_FAILED, so nothing builds.
type appDeploy struct{}

// errLate is a bind past its deadline: BUSY, and nothing is kept.
var errLate = errors.New("the bind passed receipt + 50 s")

// deployedRow is what the app's row records of its deployed context, which a new bind's signed fields compare to:
// all empty for a new app, and for one with no deploy yet.
type deployedRow struct {
	ctx, containerfile, base, exposure string
	port                               int
	egress                             []string
}

// Bind is the deploy's binder (§5.2): in quote mode nothing, as a quote reads no workspace or CAS. Else, in order:
// binding admission before any read (own_cas_pending, BUSY); the walk from the workspace's dirfd into the ticket's
// staging dir (wsfs.WalkAt), its files' bytes charged to the ticket, a link, FIFO, socket, device or bad name
// INVALID_ARGS at /context, a cap ADMISSION_REJECTED{context_too_large}; the manifest and the Containerfile parsed from
// the copy, each refusal before any P; until #749 and #750, an exposure or an egress list FLOOR_NEVER{never_available};
// the diff against the app's deployed context; the copy Put as cas/ctx/<casDigest>; all of it by receipt + 50 s, else
// BUSY. A refusal leaves no copy and no object. The binding is unchanged when the app exists and its row records the
// same CAS, Containerfile and base digests, port, exposure and egress, so the floor runs it unsigned for a clean task.
func (appDeploy) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const op = "app.deploy"
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		return b, nil
	}
	fail := func(rule string, err error) (binding, reply) {
		log.Printf("%s task %s: %s: %v", op, c.row.task, rule, err)
		return b, denyBecause(floor(ops.EffectFailed, "", op), rule, trunc(err.Error(), 1024))
	}
	late := func() bool { return !c.receipt.IsZero() && s.clock().After(c.receipt.Add(bindDeadline)) }
	busy := func() (binding, reply) {
		return b, denyBecause(floor(ops.Busy, "", op), "floor.deploy_deadline", errLate.Error())
	}
	t, rep := s.admitCAS(c, op, cas.Ctx, 0)
	if rep != nil {
		return b, rep
	}
	if s.tasks == nil {
		return fail("floor.deploy", errors.New("rootd has no task registry, so no workspace"))
	}
	acct, err := s.tasks.cfg.Accounts.Lookup(c.row.agent)
	if err != nil || accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != accounts.WorkspaceSubject(c.row.agent, c.row.uid) {
		return fail("floor.deploy", fmt.Errorf("agent %s is not the task's: %v", c.row.agent, err))
	}
	row, err := s.deployedRow(c.res.app.M)
	if err != nil {
		return fail("floor.db", err)
	}
	bud, err := s.cas.Budgets()
	if err != nil {
		return b, denyBecause(floor(ops.Busy, "", op), "floor.budgets", "budgets.toml does not parse: "+trunc(err.Error(), 900))
	}
	stage, err := t.Stage()
	if err != nil {
		return fail("floor.cas", err)
	}
	copied, err := s.copyContext(acct.Workspace, str(args, "context"), filepath.Join(stage, "ctx"), bud.Get("deploy.ctx_max_bytes"), t, late)
	var ce *wsfs.CapError
	switch {
	case errors.Is(err, errLate):
		return busy()
	case errors.As(err, &ce):
		lim := ce.Limit
		return b, denyBecause(ops.Deny(ops.AdmissionRejected, "context_too_large", ops.Slots{Op: op, By: "floor", Limit: &lim}),
			"floor.cas_admission", "the context walk: "+ce.Error())
	case errors.Is(err, wsfs.ErrNotRegular) || errors.Is(err, wsfs.ErrBadName) || errors.Is(err, fs.ErrNotExist):
		return b, denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: op, By: "floor", Subject: ops.Subject{Pointer: "/context"}, Expect: "valid"}),
			"floor.deploy_context", escaped(err.Error()))
	case err != nil:
		var r *cas.Refusal
		if errors.As(err, &r) {
			return b, casRefusal(op, err)
		}
		return fail("floor.deploy_copy", err)
	}
	dst := filepath.Join(stage, "ctx")
	bound, rep := s.bindSpec(c, str(args, "app"), dst, row)
	if rep != nil {
		return b, rep
	}
	diff, err := s.deployDiff(row.ctx, copied)
	if err != nil {
		return fail("floor.deploy_diff", err)
	}
	if late() {
		return busy()
	}
	digest, err := t.Put(dst)
	if err == nil {
		err = t.Settle()
	}
	if err != nil {
		return fail("floor.cas", err)
	}
	if late() {
		return busy()
	}
	bound["casDigest"], bound["diff"] = digest, diff
	b.bound = bound
	b.unchanged = c.res.app.M != 0 && digest == row.ctx && bound["containerfileDigest"] == row.containerfile && bound["baseDigest"] == row.base &&
		bound["port"] == int64(row.port) && bound["exposure"] == row.exposure && len(bound["egressAdded"].([]any))+len(bound["egressRemoved"].([]any)) == 0
	return b, nil
}

// copyContext copies context, a dir below the agent's workspace ws, into dst through wsfs.WalkAt, charging the ticket
// for its files' bytes ahead of the copy a chunk at a time, never past limit, and stopping once late says the bind is
// past its deadline.
func (s *server) copyContext(ws, context, dst string, limit int64, t *cas.Ticket, late func() bool) ([]wsfs.Copied, error) {
	fd, err := unix.Open(ws, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("the workspace: %w", err)
	}
	dir := os.NewFile(uintptr(fd), ws)
	defer dir.Close()
	var need, charged int64
	charge := func(n int64) error {
		if late() {
			return errLate
		}
		if need += n; need <= charged {
			return nil
		}
		add := min(max(need-charged, chargeChunk), limit-charged) // the walk refuses a need past limit before it charges
		if err := t.Add(add); err != nil {
			return err
		}
		charged += add
		return nil
	}
	return wsfs.WalkAt(dir, context, dst, wsfs.Limits{Bytes: limit, Entries: ctxEntries, Depth: ctxDepth}, charge)
}

// deployedRow reads app m's deployed context from its row: none for a new app (m 0).
func (s *server) deployedRow(m int) (deployedRow, error) {
	var r deployedRow
	if m == 0 {
		return r, nil
	}
	var egress string
	if err := s.reader().QueryRow(`SELECT coalesce(ctx_digest, ''), coalesce(containerfile_digest, ''), coalesce(base_digest, ''),
		coalesce(port, 0), exposure, egress FROM apps WHERE m=?`, m).Scan(&r.ctx, &r.containerfile, &r.base, &r.port, &r.exposure, &egress); err != nil {
		return r, err
	}
	return r, json.Unmarshal([]byte(egress), &r.egress)
}

// bindSpec reads the manifest and the Containerfile from the copy at dst and binds what they say, against the app's
// row: the manifest's refusals (INVALID_ARGS at /context or /context/<key>, FLOOR_NEVER{exposure_443} and
// {vendor_host}, HUMAN_ONLY{deputy_host}), then FLOOR_NEVER{never_available} for an exposure or egress until #749 and
// #750 land, then the Containerfile's (INVALID_ARGS at /context/<instruction>), rendered with each base system.info
// lists by its config digest. Every bound key but casDigest and diff.
func (s *server) bindSpec(c *bindCtx, app, dst string, row deployedRow) (map[string]any, reply) {
	const op = "app.deploy"
	invalid := func(err error) reply {
		var e *appspec.Error
		if !errors.As(err, &e) {
			log.Printf("%s task %s: %v", op, c.row.task, err)
			return deny(floor(ops.EffectFailed, "", op), "floor.deploy_spec")
		}
		p := "/context"
		if e.Field != "" {
			p += "/" + e.Field
		}
		return denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: op, By: "floor", Subject: ops.Subject{Pointer: p}, Expect: e.Expect}),
			"floor.deploy_spec", e.Error())
	}
	mb, err := readCopy(dst, appspec.ManifestFile, appspec.MaxManifest)
	if err != nil {
		return nil, invalid(err)
	}
	m, manifestHash, err := appspec.ParseManifest(mb)
	if errors.Is(err, appspec.ErrExposure443) {
		return nil, denyBecause(floor(ops.FloorNever, "exposure_443", op), "floor.exposure_443", err.Error())
	}
	if err != nil {
		return nil, invalid(err)
	}
	for _, e := range m.Egress {
		if h := e[:strings.LastIndexByte(e, ':')]; slices.Contains(resolve.VendorHosts, h) {
			return nil, deny(floor(ops.FloorNever, "vendor_host", op), "floor.vendor_host")
		}
	}
	for _, e := range m.Egress {
		if h := e[:strings.LastIndexByte(e, ':')]; slices.Contains(ops.DeputyHosts, h) {
			return nil, deny(floor(ops.HumanOnly, "deputy_host", op), "floor.deputy_host")
		}
	}
	// #749 builds the serve write and #750 the app's egress socket: until both, no deploy may sign for either
	if m.Exposure != "none" || len(m.Egress) > 0 {
		return nil, denyBecause(floor(ops.FloorNever, "never_available", op), "floor.not_built", "exposure and egress wait for #749 and #750")
	}
	cf, err := readCopy(dst, appspec.ContainerfileFile, appspec.MaxContainerfile)
	if err != nil {
		return nil, invalid(err)
	}
	r, err := appspec.Render(cf, s.readyConfigs())
	if err != nil {
		return nil, invalid(err)
	}
	added, removed, found, err := s.egressDelta(c.row.agent, m.Egress, row.egress)
	if err != nil {
		log.Printf("%s task %s: the workspace's last credential scan: %v", op, c.row.task, err)
		return nil, deny(floor(ops.EffectFailed, "", op), "floor.secret_scan")
	}
	return map[string]any{"app": app, "appId": int64(c.res.app.M), "new": c.res.app.M == 0, "baseDigest": r.BaseDigest(),
		"manifestHash": manifestHash, "containerfileDigest": sha(string(cf)), "port": int64(m.Port), "exposure": m.Exposure,
		"egressAdded": added, "egressRemoved": removed, "secretsFound": int64(found), "serviceReused": "", "containerfile": r.Text}, nil
}

// egressDelta is what egress, sorted, changes against the deployed list, and how many hits of the last credential
// scan of the agent's workspace work against a host it adds: secretsFound, as net.allow_domain binds its host's (§4.2).
func (s *server) egressDelta(agent string, egress, deployed []string) (added, removed []any, found int, err error) {
	added, removed = []any{}, []any{}
	var hosts []string
	for _, e := range egress {
		if !slices.Contains(deployed, e) {
			added, hosts = append(added, e), append(hosts, e[:strings.LastIndexByte(e, ':')])
		}
	}
	for _, e := range deployed {
		if !slices.Contains(egress, e) {
			removed = append(removed, e)
		}
	}
	if len(hosts) > 0 && s.tasks != nil {
		found, err = s.tasks.lastHits(agent, hosts...)
	}
	return added, removed, found, err
}

// readyConfigs maps each base system.info lists, by ref, to its config digest.
func (s *server) readyConfigs() map[string]string {
	list, _, _ := s.basePaths()
	refs, _ := readBases(list)
	m := map[string]string{}
	for _, r := range refs {
		if cfg := s.baseReady(r); cfg != "" {
			m[r.String()] = cfg
		}
	}
	return m
}

// readCopy reads file name of the copy at dst, at most max+1 bytes, so its parser refuses one past its cap. The copy
// is rootd's own, root-only, of regular files and dirs alone; a file it lacks is missing, and one that is a dir is not
// valid.
func readCopy(dst, name string, max int) ([]byte, error) {
	f, err := os.Open(filepath.Join(dst, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &appspec.Error{File: name, Expect: "present", Why: "missing from the context"}
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, &appspec.Error{File: name, Expect: "valid", Why: "not a regular file"}
	}
	return b, nil
}

// deployDiff is the deploy's diff, which P binds as a text (§5.4 step 5): one line for each path the copy adds, changes
// or deletes against the app's deployed context, Containerfile and agentbox-app.json first, then in walk order, each
// path through internal/escape with each name holding a credential shown as the credential scan shows it, and a dir's
// with a trailing "/"; at most 1 MiB (diffLines). With no deployed context in the store, every path is new.
func (s *server) deployDiff(deployed string, copied []wsfs.Copied) (string, error) {
	old, err := s.ctxTree(deployed)
	if err != nil {
		return "", err
	}
	cur := map[string]string{}
	for _, c := range copied {
		cur[c.Rel] = metaOf(c.Dir, c.Mode, c.SHA256)
	}
	paths := slices.Collect(maps.Keys(cur))
	for p := range old {
		if _, ok := cur[p]; !ok {
			paths = append(paths, p)
		}
	}
	slices.SortFunc(paths, func(a, b string) int {
		if before(a, b) {
			return -1
		}
		return 1
	})
	var out diffLines
	for _, p := range paths {
		o, inOld := old[p]
		n, inCur := cur[p]
		verb := "change"
		switch {
		case !inOld:
			verb = "add"
		case !inCur:
			verb = "delete"
		case o == n:
			continue
		}
		shown := p
		if inCur && n == "dir" || !inCur && o == "dir" {
			shown += "/"
		}
		out.add(p == appspec.ContainerfileFile || p == appspec.ManifestFile, diffLine(verb, shown, 1, 0, false))
	}
	return out.text(), nil
}

// metaOf is what a deploy's diff compares of an entry: a dir, or a file's canonical mode and SHA-256.
func metaOf(dir bool, mode fs.FileMode, sum string) string {
	if dir {
		return "dir"
	}
	return fmt.Sprintf("%o %s", mode, sum)
}

// ctxTree is the stored context digest as the diff compares it, path by path: nothing when digest is "" or the store
// no longer holds it. The object is rootd's own, root-only, so a plain walk reads it.
func (s *server) ctxTree(digest string) (map[string]string, error) {
	if digest == "" || s.cas == nil {
		return nil, nil
	}
	root, err := s.cas.Open(cas.Ctx, digest)
	if errors.Is(err, cas.ErrNoObject) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			m[filepath.ToSlash(rel)] = "dir"
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		m[filepath.ToSlash(rel)] = metaOf(false, info.Mode().Perm(), hex.EncodeToString(h.Sum(nil)))
		return err
	})
	return m, err
}

func (appDeploy) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }

// Effect is #748's build. Until it lands, an approved deploy, or an unchanged one the floor ran, fails here and builds
// nothing.
func (appDeploy) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	why := "app builds are not in this release (#748): nothing was built"
	return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: why, err: errors.New(why)}
}

// Reconcile settles a deploy whose INTENT has no RESULT: its effect does nothing in this release, so it failed.
func (appDeploy) Reconcile(s *server, row pendingRow, p pendingP) reply {
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "app builds are not in this release (#748): nothing was built")
}
