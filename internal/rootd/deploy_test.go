package rootd

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/appspec"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/secrets"
)

// deployRig is the git rig with a content store, claude's workspace holding a context in ctx, and one base system.info
// lists, as a test box has them. claude has the app other, not web, so a deploy of web is a new app's.
type deployRig struct {
	*gitRig
	ws, casDir, base, cfg string
	rt                    *fakeRuntime
}

const (
	deployManifest = `{"v":1,"port":8000,"exposure":"none","egress":[]}`
	deployFiles    = "COPY . /app\nCMD [\"/app/run\"]\n"
)

func newDeployRig(t *testing.T) *deployRig {
	t.Helper()
	g := &deployRig{gitRig: newGitRig(t)}
	g.ws = g.withSnapshots(t).ws
	testApp(t, g.s.db, "claude", "other")
	g.casDir, g.base, g.cfg = g.withDeploy(t, g.ws)
	// a deploy rig builds nothing: only the build rig fakes podman (#748)
	g.s.podman = func(_ context.Context, _ accounts.App, _ string, _ io.Writer, args ...string) error {
		t.Errorf("podman %v ran", args)
		return errors.New("no podman in the deploy rig")
	}
	g.s.stopBuilds = func(accounts.App, bool) error { t.Error("a build stop ran"); return nil }
	g.rt = withRuntime(t, g.s, g.dir) // a deploy stops and starts the app's pod
	return g
}

// withDeploy gives the rig what a deploy binds from: a content store, one base system.info lists, by ref and config
// digest, and a context in ws/ctx, the rig's claude's workspace, on a box with 16 GiB of RAM.
func (g *gitRig) withDeploy(t *testing.T, ws string) (casDir, base, cfg string) {
	t.Helper()
	casDir = g.withCAS(t)
	base, cfg = "docker.io/library/ubuntu:26.04@sha256:"+sha("base"), "sha256:"+sha("config")
	g.s.cfg.BasesList, g.s.cfg.BasesDir = filepath.Join(g.dir, "bases.list"), filepath.Join(g.dir, "bases")
	os.MkdirAll(g.s.cfg.BasesDir, 0o700)
	for p, b := range map[string]string{g.s.cfg.BasesList: base + "\n", filepath.Join(g.s.cfg.BasesDir, sha("base")+".tar"): "archive",
		filepath.Join(g.s.cfg.BasesDir, sha("base")+".config"): cfg + "\n"} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeContext(t, filepath.Join(ws, "ctx"), base, nil)
	g.setRAM(t, 16<<20)
	return casDir, base, cfg
}

// setRAM is the box's RAM from here on, in kB.
func (g *gitRig) setRAM(t *testing.T, kb int) {
	t.Helper()
	g.s.cfg.MemInfo = filepath.Join(g.dir, "meminfo")
	must(t, os.WriteFile(g.s.cfg.MemInfo, fmt.Appendf(nil, "MemTotal:       %d kB\nMemFree:          204800 kB\n", kb), 0o600))
}

// context writes the context at rel in claude's workspace (writeContext).
func (g *deployRig) context(t *testing.T, rel string, files map[string]string) {
	t.Helper()
	writeContext(t, filepath.Join(g.ws, rel), g.base, files)
}

// writeContext writes a context at d: a manifest, a Containerfile FROM base and a file, each replaced by files' entry
// of its name, and the others files names; an entry "" leaves its file out.
func writeContext(t *testing.T, d, base string, files map[string]string) {
	t.Helper()
	os.RemoveAll(d)
	all := map[string]string{appspec.ManifestFile: deployManifest, appspec.ContainerfileFile: "FROM " + base + "\n" + deployFiles, "run": "#!/bin/sh\n"}
	maps.Copy(all, files)
	for name, b := range all {
		if b == "" {
			continue
		}
		p := filepath.Join(d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(d, "run"), 0o755)
}

// deploy is claude's app.deploy of app from rel in task, with Cedar's outcome (ask: for review).
func (g *deployRig) deploy(task, app, rel, outcome string) reply {
	b, _ := json.Marshal(map[string]any{"app": app, "context": rel})
	cause := ""
	if outcome == "ask" {
		cause = "review"
	}
	return g.s.taskOp(request{Op: "task.op", Name: "app.deploy", Task: task, Agent: "claude", Args: b,
		Cedar: cedarObj(outcome, cause, nil, g.s.policy.Load().Digest(), seenEpochs(g.s, task))})
}

func (g *deployRig) n(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := g.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// stored is what cas/ holds: the names in ctx/ and .stage/.
func (g *deployRig) stored(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, d := range []string{"ctx", ".stage"} {
		es, err := os.ReadDir(filepath.Join(g.casDir, d))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			out = append(out, d+"/"+e.Name())
		}
	}
	return out
}

// boundOf is the bound inputs of pending row id's P, with its texts.
func (g *deployRig) boundOf(t *testing.T, id string) (map[string]any, map[string]string) {
	t.Helper()
	var op, h string
	var plain sql.NullString
	if err := g.s.db.QueryRow(`SELECT op, h, plaintext FROM pending WHERE id=?`, id).Scan(&op, &h, &plain); err != nil {
		t.Fatal(err)
	}
	p, err := loadP(op, h, plain, true)
	if err != nil {
		t.Fatal(err)
	}
	return p.bound, p.plain
}

// #747: a new app's deploy asks, whatever Cedar says: its P binds the copy's CAS digest, the manifest's hash and
// fields, the Containerfile's digest and its render with the base by its config digest, and the diff, Containerfile
// and agentbox-app.json first. The copy is cas/ctx/<casDigest>, held by the row, with nothing more reserved.
func TestDeployBind(t *testing.T) {
	g := newDeployRig(t)
	task := g.startTaskID(t)
	rep := g.deploy(task, "web", "ctx", "run")
	d := denialOf(t, "app.deploy", map[string]any{"app": "web", "context": "ctx"}, rep)
	if d.Code != "NEEDS_SIGNATURE" || d.Reason != "signed" || d.Channel != "cli" {
		t.Fatalf("%s", d.JSON())
	}
	bound, plain := g.boundOf(t, d.ID)
	digest := str(bound, "casDigest")
	obj := filepath.Join(g.casDir, "ctx", digest)
	tree, _, err := cas.TreeDigest(obj)
	if err != nil || tree != digest {
		t.Fatalf("cas/ctx/%s: %s %v", digest, tree, err)
	}
	cf, _ := os.ReadFile(filepath.Join(obj, appspec.ContainerfileFile))
	mf, _ := os.ReadFile(filepath.Join(obj, appspec.ManifestFile))
	c, _ := jcs.Canonical(mf)
	bases, _ := json.Marshal([]string{g.cfg})
	want := map[string]any{"app": "web", "appId": json.Number("0"), "new": true, "casDigest": digest, "baseDigest": sha(string(bases)),
		"manifestHash": sha(string(c)), "containerfileDigest": sha(string(cf)), "port": json.Number("8000"), "exposure": "none",
		"egressAdded": []any{}, "egressRemoved": []any{}, "secretsFound": json.Number("0"), "serviceReused": ""}
	for k, v := range want {
		if fmt.Sprint(bound[k]) != fmt.Sprint(v) {
			t.Errorf("bound %s: %v, want %v", k, bound[k], v)
		}
	}
	if plain["containerfile"] != "FROM "+g.cfg+"\n"+deployFiles || plain["diff"] != "add Containerfile\nadd agentbox-app.json\nadd run" {
		t.Errorf("texts %q", plain)
	}
	if g.n(t, `SELECT count(*) FROM cas_refs WHERE kind='ctx' AND digest=? AND holder=?`, digest, d.ID) != 1 ||
		g.n(t, `SELECT coalesce(sum(bytes), -1) FROM cas_reservations WHERE holder=?`, d.ID) != 0 {
		t.Errorf("the row's refs and reservation: %v", g.stored(t))
	}
	if got := g.stored(t); !slices.Equal(got, []string{"ctx/" + digest}) {
		t.Errorf("cas/ holds %v", got)
	}
	// the approval shows it: the renderer takes the P, and a human types its CAS digest's first 8 hex digits
	o, _ := ops.Lookup("app.deploy")
	var op, h string
	var pt sql.NullString
	g.s.db.QueryRow(`SELECT op, h, plaintext FROM pending WHERE id=?`, d.ID).Scan(&op, &h, &pt)
	lp, _ := loadP(op, h, pt, true)
	doc, err := render.Single(o, &lp.P, lp.plain, false)
	if err != nil || !slices.ContainsFunc(doc.Prompts, func(p render.Prompt) bool { return p.Want == digest[:8] }) {
		t.Errorf("render: %v %+v", err, doc.Prompts)
	}
}

// #747 the sign rule: with Cedar's Run, as a fake agentboxd claims it, a deploy asks when the app is new, the task is
// tainted, or the row records another CAS digest, Containerfile digest, base digest, port, exposure or egress; one
// that changes none of them runs unsigned, with INTENT and RESULT, and builds nothing: it gives the image the app has
// (#748). Cedar's Ask still asks.
func TestDeploySignRule(t *testing.T) {
	g := newDeployRig(t)
	app := testApp(t, g.s.db, "claude", "web")
	// a first bind learns the digests, and its row's denial frees the agent's CAS slot
	first := g.deploy(g.startTaskID(t), "web", "ctx", "run")
	d := denialOf(t, "app.deploy", nil, first)
	bound, _ := g.boundOf(t, d.ID)
	if _, err := g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID); err != nil {
		t.Fatal(err)
	}
	set := func(cols map[string]any) {
		t.Helper()
		row := map[string]any{"ctx_digest": bound["casDigest"], "containerfile_digest": bound["containerfileDigest"],
			"base_digest": bound["baseDigest"], "port": 8000, "exposure": "none", "egress": "[]", "image_digest": sha("image")}
		maps.Copy(row, cols)
		var q []string
		var a []any
		for k, v := range row {
			q, a = append(q, k+"=?"), append(a, v)
		}
		if _, err := g.s.db.Exec(`UPDATE apps SET `+strings.Join(q, ", ")+` WHERE m=?`, append(a, app.M)...); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name    string
		cols    map[string]any
		outcome string
		tainted bool
		want    string
	}{
		{"nothing signed changes", nil, "run", false, ""},
		{"another CAS digest", map[string]any{"ctx_digest": sha("other")}, "run", false, "NEEDS_SIGNATURE"},
		{"another Containerfile digest", map[string]any{"containerfile_digest": sha("other")}, "run", false, "NEEDS_SIGNATURE"},
		{"another base digest", map[string]any{"base_digest": sha("other")}, "run", false, "NEEDS_SIGNATURE"},
		{"another port", map[string]any{"port": 9000}, "run", false, "NEEDS_SIGNATURE"},
		{"another exposure", map[string]any{"exposure": "tailnet"}, "run", false, "NEEDS_SIGNATURE"},
		{"another egress", map[string]any{"egress": `["api.example.com:443"]`}, "run", false, "NEEDS_SIGNATURE"},
		{"no deploy yet", map[string]any{"ctx_digest": nil, "containerfile_digest": nil, "base_digest": nil, "port": nil}, "run", false, "NEEDS_SIGNATURE"},
		{"a tainted task", nil, "run", true, "NEEDS_SIGNATURE"},
		{"Cedar asks", nil, "ask", false, "NEEDS_SIGNATURE"},
	} {
		t.Run(c.name, func(t *testing.T) {
			set(c.cols)
			task := g.startTaskID(t)
			if c.tainted {
				g.taintTask(t, task)
			}
			intents := strings.Count(g.chain(), `"type":"INTENT"`)
			rep := g.deploy(task, "web", "ctx", c.outcome)
			if c.want == "" { // #748: it runs the image it has and builds nothing
				var state string
				g.s.db.QueryRow(`SELECT state FROM pending WHERE kind='run' AND task=?`, task).Scan(&state)
				if rep["ok"] != true || rep["result"].(map[string]any)["digest"] != sha("image") || state != "executed" ||
					strings.Count(g.chain(), `"type":"INTENT"`) != intents+1 {
					t.Errorf("%v, the run row %s", rep, state)
				}
				return
			}
			d := denialOf(t, "app.deploy", nil, rep)
			if d.Code != c.want {
				t.Fatalf("%s", d.JSON())
			}
			if _, err := g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// taintTask taints task, as a broker's TAINT record would.
func (g *gitRig) taintTask(t *testing.T, task string) {
	t.Helper()
	if err := g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "test"}); err != nil {
		t.Fatal(err)
	}
}

// #747: each refusal comes before any P and leaves no copy or object in cas/: a second deploy while the first asks
// (own_cas_pending), each cap (context_too_large), a link, a bad name, a missing file, each manifest and Containerfile
// refusal, tailnet:443, an egress entry no list can hold, and a vendor or deputy host.
func TestDeployRefusals(t *testing.T) {
	g := newDeployRig(t)
	saved := [2]int{ctxEntries, ctxDepth}
	ctxEntries, ctxDepth = 10, 3
	t.Cleanup(func() { ctxEntries, ctxDepth = saved[0], saved[1] })
	if err := os.WriteFile(g.s.cfg.Budgets, []byte("deploy.ctx_max_bytes = 1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type c struct {
		name            string
		files           map[string]string
		plant           func(ctx string)
		code, what, ptr string
	}
	cases := []c{
		{name: "a link", plant: func(ctx string) { os.Symlink("/etc/passwd", filepath.Join(ctx, "l")) }, code: "INVALID_ARGS", ptr: "/context"},
		{name: "a bidi control in a name", files: map[string]string{"a\u202eb": "x"}, code: "INVALID_ARGS", ptr: "/context"},
		{name: "past deploy.ctx_max_bytes", files: map[string]string{"big": strings.Repeat("x", 1001)}, code: "ADMISSION_REJECTED", what: "context_too_large"},
		{name: "past the entries cap", files: map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "5", "f": "6", "g": "7", "h": "8"},
			code: "ADMISSION_REJECTED", what: "context_too_large"},
		{name: "past the depth cap", files: map[string]string{"a/b/c/d": "x"}, code: "ADMISSION_REJECTED", what: "context_too_large"},
		{name: "no Containerfile", files: map[string]string{appspec.ContainerfileFile: ""}, code: "INVALID_ARGS", ptr: "/context"},
		{name: "no manifest", files: map[string]string{appspec.ManifestFile: ""}, code: "INVALID_ARGS", ptr: "/context"},
		{name: "a manifest key", files: map[string]string{appspec.ManifestFile: `{"v":1,"port":80,"exposure":"none","egress":[]}`}, code: "INVALID_ARGS",
			ptr: "/context/port"},
		{name: "tailnet:443", files: map[string]string{appspec.ManifestFile: `{"v":1,"port":443,"exposure":"tailnet","egress":[]}`}, code: "FLOOR_NEVER",
			what: "exposure_443"},
		{name: "a vendor host", files: map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"none","egress":["api.anthropic.com:443"]}`},
			code: "FLOOR_NEVER", what: "vendor_host"},
		{name: "a deputy host", files: map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"none","egress":["proxy.golang.org:443"]}`},
			code: "HUMAN_ONLY", what: "deputy_host"},
		{name: "an egress host of one label", files: map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"none","egress":["registry:443"]}`},
			code: "INVALID_ARGS", ptr: "/context/egress"},
		{name: "USER", files: map[string]string{appspec.ContainerfileFile: "FROM " + g.base + "\nUSER app\n"}, code: "INVALID_ARGS", ptr: "/context/USER"},
		{name: "ADD", files: map[string]string{appspec.ContainerfileFile: "FROM " + g.base + "\nADD x /x\n"}, code: "INVALID_ARGS", ptr: "/context/ADD"},
		{name: "a base system.info doesn't list", files: map[string]string{appspec.ContainerfileFile: "FROM docker.io/library/debian@sha256:" + sha("d") + "\n"},
			code: "INVALID_ARGS", ptr: "/context/FROM"},
		{name: "a RUN flag", files: map[string]string{appspec.ContainerfileFile: "FROM " + g.base + "\nRUN --network=host true\n"}, code: "INVALID_ARGS",
			ptr: "/context/RUN"},
		{name: "a context that is a file", code: "INVALID_ARGS", ptr: "/context"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g.context(t, "ctx", c.files)
			rel := "ctx"
			if c.plant != nil {
				c.plant(filepath.Join(g.ws, "ctx"))
			}
			if c.name == "a context that is a file" {
				rel = "ctx/run"
			}
			before := g.n(t, `SELECT count(*) FROM pending`)
			d := denialOf(t, "app.deploy", map[string]any{"app": "web", "context": rel}, g.deploy(g.startTaskID(t), "web", rel, "run"))
			ptr := ""
			if d.Subject != nil {
				ptr = d.Subject.Pointer
			}
			if d.Code != c.code || d.What != c.what || ptr != c.ptr {
				t.Errorf("%s", d.JSON())
			}
			if got := g.stored(t); len(got) > 0 || g.n(t, `SELECT count(*) FROM pending`) != before ||
				g.n(t, `SELECT count(*) FROM cas_reservations`)+g.n(t, `SELECT count(*) FROM cas_refs`) != 0 {
				t.Errorf("cas/ holds %v; rows %d then %d", got, before, g.n(t, `SELECT count(*) FROM pending`))
			}
		})
	}
	t.Run("a second deploy while the first asks", func(t *testing.T) {
		g.context(t, "ctx", nil)
		first := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
		stored := g.stored(t)
		d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
		if first.Code != "NEEDS_SIGNATURE" || d.Code != "ADMISSION_REJECTED" || d.What != "own_cas_pending" || !slices.Equal(g.stored(t), stored) {
			t.Errorf("%s then %s; cas/ %v then %v", first.JSON(), d.JSON(), stored, g.stored(t))
		}
	})
}

// #747: the walk charges each dir's files' bytes exactly, so a store with room for the context and little more takes
// the deploy, with no BUSY and no cas_full alert. A charge a chunk ahead of the copy refused it near the limit.
func TestDeployNearFull(t *testing.T) {
	g := newDeployRig(t)
	if err := os.WriteFile(g.s.cfg.Budgets, []byte("cas.max_bytes = 4096\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	g.s.casAlert.mu.Lock()
	alerted := !g.s.casAlert.last.IsZero()
	g.s.casAlert.mu.Unlock()
	if d.Code != "NEEDS_SIGNATURE" || alerted {
		t.Errorf("%s; cas_full alerted %v", d.JSON(), alerted)
	}
}

// ramFor is the least RAM, in MiB steps of kB, on which rootd holds n live apps.
func ramFor(n int) int {
	for kb := 0; ; kb += 1 << 10 {
		if accounts.MaxApps(uint64(kb)<<10) == n {
			return kb
		}
	}
}

// #926: a box holds as many live apps as its RAM gives each a part a deploy works in. With that many live, a new app's
// deploy is CAP_REACHED{live_apps} before anything is read or kept: no row, no copy, no app. It names the limit and the
// command that makes room. A redeploy of an app the box has asks as ever, and so does a new app's deploy once an app is
// gone. A box whose RAM rootd can't read takes no new app.
func TestDeployAppLimit(t *testing.T) {
	g := newDeployRig(t)
	live, err := accounts.LiveApps(g.s.db)
	must(t, err)
	g.setRAM(t, ramFor(live))
	rows := g.n(t, `SELECT count(*) FROM pending`)
	for _, rel := range []string{"ctx", "nosuch"} { // the box is full, whatever the context holds
		d := denialOf(t, "app.deploy", map[string]any{"app": "web", "context": rel}, g.deploy(g.startTaskID(t), "web", rel, "run"))
		if d.Code != "CAP_REACHED" || d.What != "live_apps" || d.Next != ops.Human || d.Limit == nil || *d.Limit != int64(live) || d.Remedy[0].Admin != "agentbox app remove" {
			t.Errorf("a new app on a full box: %s", d.JSON())
		}
	}
	if n, _ := accounts.LiveApps(g.s.db); n != live || len(g.stored(t)) != 0 || g.n(t, `SELECT count(*) FROM pending`) != rows || g.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("the refusals left %d apps, %v in cas/, %d rows", n, g.stored(t), g.n(t, `SELECT count(*) FROM pending`)-rows)
	}
	asks := func(name, app string) {
		t.Helper()
		d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), app, "ctx", "run"))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Errorf("%s: %s", name, d.JSON())
		}
		if _, err := g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID); err != nil { // its CAS slot
			t.Fatal(err)
		}
	}
	asks("a redeploy on a full box", "other")
	if _, err := g.s.db.Exec(`UPDATE apps SET state='retired' WHERE name='claude'`); err != nil {
		t.Fatal(err)
	}
	asks("a new app once one is gone", "web")
	must(t, os.Remove(g.s.cfg.MemInfo))
	if d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run")); d.Code != "EFFECT_FAILED" || d.What != "" {
		t.Errorf("a new app on a box of unknown RAM: %s", d.JSON())
	}
}

// #747: a quote reads no workspace and no CAS and writes nothing: app.deploy prices as a signed CLI ask, inexact.
func TestDeployQuote(t *testing.T) {
	g := newDeployRig(t)
	task := g.startTaskID(t)
	rep := g.quoteIn(task, []any{it("app.deploy", map[string]any{"app": "web", "context": "ctx"})}, map[string]any{"outcome": "run", "cause": "", "denial": nil})
	res, _ := rep["result"].(ops.QuoteReply)
	if rep["ok"] != true || len(res.Items) != 1 || res.Items[0] != (ops.QuoteItem{Cost: "ask_cli", Reason: "signed"}) {
		t.Fatalf("%v", rep)
	}
	if got := g.stored(t); len(got) > 0 || g.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("the quote wrote %v", got)
	}
}

// #747 the racer: while the bind walks, the agent swaps the manifest between two ports. Each bound port and
// manifestHash is the one of the manifest in the stored copy, whatever the workspace holds by then.
func TestDeployManifestRace(t *testing.T) {
	g := newDeployRig(t)
	ctx := filepath.Join(g.ws, "ctx")
	for i := range 200 { // a walk long enough to swap under
		os.WriteFile(filepath.Join(ctx, fmt.Sprintf("f%03d", i)), bytes.Repeat([]byte{'x'}, 1024), 0o644)
	}
	a, b := []byte(deployManifest), []byte(strings.Replace(deployManifest, "8000", "9000", 1))
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load(); i++ {
			tmp := filepath.Join(ctx, ".m")
			os.WriteFile(tmp, [][]byte{a, b}[i%2], 0o644)
			os.Rename(tmp, filepath.Join(ctx, appspec.ManifestFile))
		}
	}()
	ports := map[string]bool{}
	for range 12 {
		d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
		if d.Code != "NEEDS_SIGNATURE" {
			continue // a walk that met the swap's temp name, or its rename, between its listing and its open
		}
		bound, _ := g.boundOf(t, d.ID)
		m, h, err := appspec.ParseManifest(mustRead(t, filepath.Join(g.casDir, "ctx", str(bound, "casDigest"), appspec.ManifestFile)))
		if err != nil || fmt.Sprint(bound["port"]) != fmt.Sprint(m.Port) || bound["manifestHash"] != h {
			t.Fatalf("bound port %v and hash %v; the stored manifest's %d %s %v", bound["port"], bound["manifestHash"], m.Port, h, err)
		}
		ports[fmt.Sprint(m.Port)] = true
		g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID)
	}
	stop.Store(true)
	wg.Wait()
	if len(ports) == 0 {
		t.Fatal("no bind asked")
	}
	t.Logf("bound ports: %v", slices.Sorted(maps.Keys(ports)))
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// #747: past receipt + 50 s the bind is BUSY and keeps nothing.
func TestDeployDeadline(t *testing.T) {
	g := newDeployRig(t)
	start := time.Now()
	var calls atomic.Int64
	g.s.now = func() time.Time { // the receipt, then 51 s later from the walk on
		if calls.Add(1) > 1 {
			return start.Add(51 * time.Second)
		}
		return start
	}
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	if d.Code != "BUSY" || len(g.stored(t)) > 0 || g.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("%s; cas/ %v", d.JSON(), g.stored(t))
	}
}

// #747: a redeploy lists each path it changes against the deployed context, Containerfile and agentbox-app.json first,
// a dir's with a trailing "/".
func TestDeployDiff(t *testing.T) {
	g := newDeployRig(t)
	app := testApp(t, g.s.db, "claude", "web")
	g.context(t, "ctx", map[string]string{"lib/a.go": "a", "lib/b.go": "b", "old": "o"})
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	bound, _ := g.boundOf(t, d.ID)
	g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID)
	// the deployed context, kept by the app as #748's recording transaction will keep it
	if err := cas.Ref(g.s.db, cas.Ctx, str(bound, "casDigest"), "app-1"); err != nil {
		t.Fatal(err)
	}
	g.s.db.Exec(`UPDATE apps SET ctx_digest=? WHERE m=?`, bound["casDigest"], app.M)
	g.context(t, "ctx", map[string]string{appspec.ContainerfileFile: "FROM " + g.base + "\nCMD [\"/app/run2\"]\n", "lib/a.go": "a2", "lib/b.go": "b",
		"new/x": "x"})
	d = denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	_, plain := g.boundOf(t, d.ID)
	if want := "change Containerfile\nchange lib/a.go\nadd new/\nadd new/x\ndelete old"; plain["diff"] != want {
		t.Errorf("diff %q, want %q", plain["diff"], want)
	}
}

// #747 the P golden: a deploy bound from a fixed context, as its P stores it, byte for byte.
func TestDeployPGolden(t *testing.T) {
	g := newDeployRig(t)
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	bound, plain := g.boundOf(t, d.ID)
	for k, v := range plain {
		bound[k] = v
	}
	for _, k := range []string{"appId", "port", "secretsFound"} {
		n, _ := bound[k].(json.Number).Int64()
		bound[k] = n
	}
	st, err := buildP(fixedIn("app.deploy", map[string]any{"app": "web", "context": "ctx"}, bound, false))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(map[string]any{"P": st.op, "H": st.h, "Bound": st.bound, "Plaintext": st.plaintext})
	path := filepath.Join("testdata", "p-app-deploy.golden")
	if *update {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(path); err != nil || !bytes.Equal(want, out.Bytes()) {
		t.Errorf("the deploy's P differs from %s (-update rewrites it): %v\n%s", path, err, out.Bytes())
	}
}

// #747: what a manifest's egress changes against the deployed list, and the credentials of the workspace's last scan
// that work against a host it adds, each once: a GitHub token for github.com, a private key for any host.
func TestDeployEgressDelta(t *testing.T) {
	x := newEgressRig(t)
	acct, _ := x.s.tasks.cfg.Accounts.Lookup("claude")
	x.scan("claude", nil, ghHit, secrets.Hit{Path: "k.pem", Rule: "private-key", Line: 1}, secrets.Hit{Path: "n.txt", Rule: "npm-access-token", Line: 1})
	if _, _, rep := x.s.tasks.rescan(acct, 3, true); rep != nil {
		t.Fatal(rep)
	}
	for _, c := range []struct {
		egress, deployed []string
		added, removed   string
		found            int
	}{
		{nil, nil, "[]", "[]", 0},
		{[]string{"github.com:443", "new.example:443"}, nil, "[github.com:443 new.example:443]", "[]", 2},
		{[]string{"github.com:443"}, []string{"github.com:443"}, "[]", "[]", 0}, // nothing added: no scan read
		{[]string{"new.example:443"}, []string{"a.example:443", "new.example:443"}, "[]", "[a.example:443]", 0},
		{[]string{"b.example:80"}, []string{"a.example:443"}, "[b.example:80]", "[a.example:443]", 1},
	} {
		added, removed, found, err := x.s.egressDelta("claude", c.egress, c.deployed)
		if err != nil || fmt.Sprint(added) != c.added || fmt.Sprint(removed) != c.removed || found != c.found {
			t.Errorf("%v over %v: %v %v %d %v", c.egress, c.deployed, added, removed, found, err)
		}
	}
}
