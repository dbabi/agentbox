package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/appspec"
	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/ntfy"
	"agentbox/internal/rootd/accounts"
)

// asked is a new task's op, which must ask: its pending id.
func (g *gitRig) asked(t *testing.T, op string, args map[string]any) string {
	t.Helper()
	d := denialOf(t, op, args, g.opIn(g.startTaskID(t), op, args))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s %v: %s", op, args, d.JSON())
	}
	return d.ID
}

// #752: app.logs taints its task with its INTENT, before rootd opens a log, and answers with the last build's lines and
// then the app's, redacted; the audit keeps their hash and length alone. Any failed read, as one of a log that is a link,
// leaves the task tainted and gives it no text. Another agent's app and a missing one are one miss, with no INTENT and
// no taint.
func TestAppLogs(t *testing.T) {
	g := newGitRig(t)
	ts := newFakeTS()
	g.s.cfg.AppImages, g.s.tsCLI = filepath.Join(g.dir, "images"), ts.run
	a, err := accounts.LookupApp(g.s.db, 1, "a")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(g.s.appImages(a), "logs")
	must(t, os.MkdirAll(dir, 0o711))
	args := map[string]any{"app": "a"}
	read := func(args map[string]any) string {
		t.Helper()
		g.task, g.c = g.startTask(t)
		rep := g.op("app.logs", args)
		if tainted, _, _ := g.s.effectiveTaint(g.task); rep["ok"] != true || !tainted {
			t.Fatalf("app.logs: %v, its task tainted %v", rep, tainted)
		}
		return jsonOf(rep["result"])
	}
	if got := read(args); got != `{"log":[]}` {
		t.Errorf("no log yet: %s", got)
	}

	rec := "2026-12-23T14:08:18.123456789-07:00 stdout F "
	log := func(name, text string) { must(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)) }
	log("build.log", "STEP 1: FROM base\nRUN curl http://10.1.2.3/\n")
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		err := ack(r)
		if r["type"] == "INTENT" { // the text appears only now, so an answer with it was read after the INTENT
			if tainted, _, _ := g.s.effectiveTaint(g.task); !tainted {
				t.Error("the INTENT left the task clean")
			}
			log("app.log", rec+"d752-marker GET / by ada@example.com via box.tail1234.ts.net\n"+rec+"svc:claude-a of tail1234 on 45001, 10001\n"+
				rec+"uid 71001 in app-1\n")
		}
		return err
	}
	want := `{"log":["build log:","STEP 1: FROM base","RUN curl http://[ip]/","app log:","d752-marker GET / by [email] via [host]",` +
		`"[service] of [tailnet] on [app-id], [app-id]","uid [app-id] in [app-id]"]}`
	if got := read(args); got != want {
		t.Errorf("the logs:\n got %s\nwant %s", got, want)
	}
	if got := read(map[string]any{"app": "a", "lines": 1}); got != `{"log":["build log:","STEP 1: FROM base","RUN curl http://[ip]/","app log:","uid [app-id] in [app-id]"]}` {
		t.Errorf("one line: %s", got)
	}
	ts.down = true // the tailnet's label is phone setup's then
	saved := ntfy.PhonePath
	t.Cleanup(func() { ntfy.PhonePath = saved })
	ntfy.PhonePath = filepath.Join(g.dir, "phone.json")
	must(t, ntfy.WritePhone(ntfy.PhonePath, ntfy.Phone{Box: tsBox}))
	if got := read(args); got != want {
		t.Errorf("with tailscaled down:\n got %s\nwant %s", got, want)
	}
	g.s.audit = ack
	if c := g.chain(); strings.Contains(c, "d752-marker") || !strings.Contains(c, `"outputs":{"log":{"len":`) {
		t.Error("the audit chain holds a log's text, or no hashed RESULT")
	}

	must(t, os.Remove(filepath.Join(dir, "app.log")))
	must(t, os.Symlink(filepath.Join(dir, "build.log"), filepath.Join(dir, "app.log")))
	g.task, g.c = g.startTask(t)
	rep := g.op("app.logs", args)
	if tainted, _, _ := g.s.effectiveTaint(g.task); denialOf(t, "app.logs", args, rep).Code != "EFFECT_FAILED" || !tainted || strings.Contains(jsonOf(rep), "STEP 1") {
		t.Errorf("a log that is a link: %v, the task tainted %v", rep, tainted)
	}

	otherApp(t, g, "codex", "theirs")
	g.task, g.c = g.startTask(t)
	var miss []string
	for _, name := range []string{"theirs", "nosuch"} {
		args := map[string]any{"app": name}
		d := denialOf(t, "app.logs", args, g.op("app.logs", args))
		miss = append(miss, d.Code+" "+d.What+" "+d.By)
	}
	if tainted, _, _ := g.s.effectiveTaint(g.task); tainted || miss[0] != "NOT_FOUND_OR_NOT_OWNED  floor" || miss[1] != miss[0] ||
		strings.Contains(g.chain(), `"args":{"app":"theirs"}`) {
		t.Errorf("another agent's app and a missing one: %q, the task tainted %v", miss, tainted)
	}
}

// revisions is claude's app web after two deploys, ctx and then v2, with another run file and the same manifest: what
// each one's row had.
func (g *buildRig) revisions(t *testing.T) (v1, v2 map[string]string) {
	t.Helper()
	g.context(t, "v2", map[string]string{appspec.ContainerfileFile: "FROM " + g.base + "\nENV V=2\n" + deployFiles, "run": "#!/bin/sh\necho v2\n"})
	for _, rel := range []string{"ctx", "v2"} {
		if _, _, rep := g.approved(t, "web", rel); rep["ok"] != true {
			t.Fatalf("the deploy of %s: %v", rel, rep)
		}
		v1, v2 = v2, g.appRow(t, "web")
	}
	return v1, v2
}

// rolledBack is row with its current and previous revision swapped, running.
func rolledBack(row map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range row {
		out[k] = v
	}
	for k, prev := range map[string]string{"ctx": "prevCtx", "image": "prevImage", "manifest": "prevManifest", "containerfile": "prevContainerfile", "base": "prevBase"} {
		out[k], out[prev] = row[prev], row[k]
	}
	out["state"] = "running"
	return out
}

// #752: app.rollback goes back to the app's previous image, by its digest: P binds that and the image the app runs, and
// the effect stops the pod, swaps the image, context, Containerfile and base digests and the two contexts' CAS holders in
// one transaction, and starts the older image, whether the app ran or not. After it a redeploy of the newer context
// asks and builds, one of the older context is unchanged, and a second rollback goes forward again.
func TestAppRollback(t *testing.T) {
	g := newBuildRig(t)
	v1, v2 := g.revisions(t)
	args := map[string]any{"app": "web", "imageDigest": v1["image"]}
	id := g.asked(t, "app.rollback", args)
	m, _ := strconv.Atoi(v2["m"])
	bound, _ := g.boundOf(t, id)
	if fmt.Sprint(bound) != fmt.Sprint(map[string]any{"app": "web", "appId": json.Number(v2["m"]), "imageDigest": v1["image"], "fromDigest": v2["image"]}) {
		t.Errorf("P binds %v", bound)
	}
	var atStop []string
	g.rt.onStop = func() { atStop = append(atStop, g.appRow(t, "web")["image"]) }
	g.rt.take()
	rep := g.approve(t, id)
	g.rt.onStop = nil
	a, _ := accounts.AppByM(g.s.db, m)
	calls := g.rt.take()
	stop := slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, " stop "+a.User()+"-pod.service") })
	start := slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, " start "+a.User()+"-pod.service") })
	if rep["ok"] != true || !slices.Equal(atStop, []string{v2["image"]}) || stop < 0 || start < stop {
		t.Errorf("the rollback: %v; stopped with the row at %q, calls %q", rep, atStop, calls)
	}
	if row := g.appRow(t, "web"); fmt.Sprint(row) != fmt.Sprint(rolledBack(v2)) {
		t.Errorf("the row:\n got %v\nwant %v", row, rolledBack(v2))
	}
	if u := string(mustRead(t, filepath.Join(g.s.appUnits(a), a.User()+"-app.container"))); !strings.Contains(u, "\nImage="+v1["image"]+"\n") {
		t.Errorf("the app's container runs another image:\n%s", u)
	}
	if h1, h2 := g.holders(t, v1["ctx"]), g.holders(t, v2["ctx"]); !slices.Equal(h1, []string{"app:" + v2["m"]}) || !slices.Equal(h2, []string{"app:" + v2["m"] + ":prev"}) {
		t.Errorf("holders: the older context's %v, the newer's %v", h1, h2)
	}

	// the older context is the deployed one now, so its deploy runs unsigned and builds nothing
	builds := g.pod.builds
	if rep := g.deploy(g.startTaskID(t), "web", "ctx", "run"); rep["ok"] != true || g.pod.builds != builds {
		t.Errorf("a deploy of the older context: %v, %d builds", rep, g.pod.builds-builds)
	}
	// a rollback goes forward too, from an app that is stopped or failed as from one that runs
	for _, state := range []string{"stopped", "failed"} {
		if _, err := g.s.db.Exec(`UPDATE apps SET state=? WHERE m=?`, state, m); err != nil {
			t.Fatal(err)
		}
		was := g.appRow(t, "web")
		if rep := g.approve(t, g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": was["prevImage"]})); rep["ok"] != true ||
			fmt.Sprint(g.appRow(t, "web")) != fmt.Sprint(rolledBack(was)) || !g.s.appLive(a) {
			t.Errorf("a rollback of a %s app: %v, row %v", state, rep, g.appRow(t, "web"))
		}
	}
	// the newer context's deploy asks and builds, and the older revision is its previous one
	if _, _, rep := g.approved(t, "web", "v2"); rep["ok"] != true || g.pod.builds != builds+1 {
		t.Errorf("a deploy of the newer context: %v, %d builds", rep, g.pod.builds-builds)
	}
	row := g.appRow(t, "web")
	if h1, h2 := g.holders(t, v1["ctx"]), g.holders(t, v2["ctx"]); row["ctx"] != v2["ctx"] || row["prevImage"] != v1["image"] || g.pod.images[v1["image"]] == nil ||
		!slices.Equal(h1, []string{"app:" + v2["m"] + ":prev"}) || !slices.Equal(h2, []string{"app:" + v2["m"]}) {
		t.Errorf("then: row %v, holders %v and %v", row, h1, h2)
	}
}

// A rollback of an app with egress takes its way out off before the pod stops, as a deploy does, and the older image's
// start gives it back with the same list (§2.1 Revocation, #750).
func TestAppRollbackEgress(t *testing.T) {
	g := newBuildRig(t)
	egressProxy(t, g.gitRig, g.rt)
	var image string
	for _, rel := range []string{"v1", "v2"} {
		image = g.appRow(t, "web")["image"]
		g.context(t, rel, map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"none","egress":["api.example.com:443"]}`, "run": "#!/bin/sh\necho " + rel + "\n"})
		if _, _, rep := g.approved(t, "web", rel); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	a, err := accounts.LookupApp(g.s.db, 1, "web")
	if err != nil {
		t.Fatal(err)
	}
	g.rt.take()
	rep := g.approve(t, g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": image}))
	var got []string
	for _, c := range g.rt.take() {
		for _, verb := range []string{"stop", "start"} {
			if strings.Contains(c, " "+verb+" "+a.User()+"-pod.service") {
				got = append(got, verb)
			}
		}
		if strings.HasPrefix(c, "proxy ") {
			got = append(got, c)
		}
	}
	if want := []string{revokes(a, "running", true), "stop", registers(a, "running", "[api.example.com:443]"), "start"}; rep["ok"] != true || !slices.Equal(got, want) {
		t.Errorf("the rollback: %v, calls\n got %q\nwant %q", rep, got, want)
	}
}

// #752: a rollback to any image but the previous one is INVALID_ARGS at /imageDigest, with no ask, and so is one to a
// previous image whose deploy had another manifest: a human signed the port, exposure and egress it would run with. A
// quote prices it the same. Once asked, a deploy that lands first makes the rollback STALE{cas_changed}, and it changes
// nothing; so does a rollback of an app that agent.remove retired, NOT_FOUND_OR_NOT_OWNED.
func TestAppRollbackRefusals(t *testing.T) {
	g := newBuildRig(t)
	g.roomy(t)
	refused := func(what, app, to string) {
		t.Helper()
		args, asks := map[string]any{"app": app, "imageDigest": to}, g.asks()
		d := denialOf(t, "app.rollback", args, g.opIn(g.startTaskID(t), "app.rollback", args))
		q := g.quoted(t, g.startTaskID(t), []any{it("app.rollback", args)}).Items[0]
		if d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/imageDigest" || g.asks() != asks || q.Reason != "INVALID_ARGS" || !q.Exact {
			t.Errorf("%s: %s, quoted %+v, %d asks", what, d.JSON(), q, g.asks()-asks)
		}
	}
	refused("an app that was never deployed", "other", strings.Repeat("d", 64))
	if _, _, rep := g.approved(t, "blog", "ctx"); rep["ok"] != true {
		t.Fatal(rep)
	}
	refused("an app with no previous image", "blog", g.appRow(t, "blog")["image"])
	v1, v2 := g.revisions(t)
	refused("a digest no deploy made", "web", strings.Repeat("d", 64))
	refused("the image it runs", "web", v2["image"])
	if q := g.quoted(t, g.startTaskID(t), []any{it("app.rollback", map[string]any{"app": "web"})}).Items[0]; q.Reason != "signed" || q.Exact {
		t.Errorf("a quote with no digest: %+v", q)
	}

	// a human signs the image it goes from too: v1's is the previous one again, but another image runs
	args := map[string]any{"app": "web", "imageDigest": v1["image"]}
	first, second := g.asked(t, "app.rollback", args), g.asked(t, "app.rollback", args)
	if rep := g.approve(t, first); rep["ok"] != true {
		t.Fatal(rep)
	}
	g.context(t, "v2b", map[string]string{"run": "#!/bin/sh\necho v2b\n"})
	if _, _, rep := g.approved(t, "web", "v2b"); rep["ok"] != true {
		t.Fatal(rep)
	}
	v2 = g.appRow(t, "web")
	if rep := g.approve(t, second); v2["prevImage"] != v1["image"] || rep["state"] != "refused" || rep["reason"] != "STALE:cas_changed" {
		t.Errorf("a rollback from an image that is gone, with the same previous one: %v, row %v", rep, v2)
	}

	id := g.asked(t, "app.rollback", args)
	g.context(t, "v3", map[string]string{appspec.ManifestFile: `{"v":1,"port":8001,"exposure":"none","egress":[]}`})
	if _, _, rep := g.approved(t, "web", "v3"); rep["ok"] != true {
		t.Fatal(rep)
	}
	v3 := g.appRow(t, "web")
	if rep := g.approve(t, id); rep["state"] != "refused" || rep["reason"] != "STALE:cas_changed" || fmt.Sprint(g.appRow(t, "web")) != fmt.Sprint(v3) {
		t.Errorf("a rollback a deploy came before: %v, row %v", rep, g.appRow(t, "web"))
	}
	refused("a previous image with another manifest", "web", v2["image"])

	g.context(t, "v4", map[string]string{appspec.ManifestFile: `{"v":1,"port":8001,"exposure":"none","egress":[]}`, "run": "#!/bin/sh\necho v4\n"})
	if _, _, rep := g.approved(t, "web", "v4"); rep["ok"] != true {
		t.Fatal(rep)
	}
	id = g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": v3["image"]})
	if _, err := accounts.Retire(g.s.db, "claude", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if rep := g.approve(t, id); rep["state"] != "refused" || rep["reason"] != "NOT_FOUND_OR_NOT_OWNED" {
		t.Errorf("a rollback of a retired app: %v", rep)
	}
}

// #752: a rollback that can't go through leaves the app as it was: one whose older image podman lacks doesn't even stop
// the pod, and one whose transaction fails starts it again, unless the app was stopped.
func TestAppRollbackFails(t *testing.T) {
	g := newBuildRig(t)
	v1, _ := g.revisions(t)
	args := map[string]any{"app": "web", "imageDigest": v1["image"]}
	podman := g.s.podman
	g.s.podman = func(ctx context.Context, a accounts.App, unit string, out io.Writer, argv ...string) error {
		if argv[0] == "image" && argv[len(argv)-1] == v1["image"] {
			return errors.New("no such image")
		}
		return podman(ctx, a, unit, out, argv...)
	}
	stops := func() (n int) {
		for _, c := range g.rt.take() {
			if strings.Contains(c, "-pod.service") && strings.Contains(c, " stop ") {
				n++
			}
		}
		return n
	}
	reason := "EFFECT_FAILED"
	check := func(what string, want int, live bool) {
		t.Helper()
		was := g.appRow(t, "web")
		g.rt.take()
		id := g.asked(t, "app.rollback", args)
		rep := g.approve(t, id)
		a, _ := accounts.LookupApp(g.s.db, 1, "web")
		if n := stops(); rep["state"] != "failed" || rep["reason"] != reason || n != want || g.s.appLive(a) != live || fmt.Sprint(g.appRow(t, "web")) != fmt.Sprint(was) {
			t.Errorf("%s: %v, %d stops, live %v, row %v", what, rep, n, g.s.appLive(a), g.appRow(t, "web"))
		}
	}
	check("podman lacks the older image", 0, true)
	lacks := g.s.podman
	g.s.podman = func(ctx context.Context, a accounts.App, unit string, out io.Writer, argv ...string) error {
		oomEvent(t, g.s, a, true, true)
		return lacks(ctx, a, unit, out, argv...)
	}
	reason = "EFFECT_FAILED:memory" // #926
	check("the kernel ends podman, as the app's part of RAM is full", 0, true)
	g.s.podman, reason = podman, "EFFECT_FAILED"
	if _, err := g.s.db.Exec(`CREATE TRIGGER no_swap BEFORE UPDATE OF image_digest ON apps BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	check("the swap fails", 1, true)
	if rep := g.opIn(g.startTaskID(t), "app.stop", map[string]any{"app": "web"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	check("the swap of a stopped app fails", 1, false)
}

// #752: a rollback that rootd's stop cut off settles by the app's row before rootd listens: executed once the revisions are
// swapped, and rootd's start starts the older image; failed before that, with the app as it was.
func TestAppRollbackCrash(t *testing.T) {
	for _, c := range []struct{ point, want string }{{"app.rollback.swapped", "ask executed  -"}, {"pending.intent", "ask failed EFFECT_FAILED -"}} {
		t.Run(c.point, func(t *testing.T) {
			g := newBuildRig(t)
			v1, want := g.revisions(t)
			if c.point == "app.rollback.swapped" { // of a stopped app, whose base is newer than its previous one's
				if _, err := g.s.db.Exec(`UPDATE apps SET state='stopped', prev_base_digest=? WHERE name='web'`, sha("older base")); err != nil {
					t.Fatal(err)
				}
				want = rolledBack(g.appRow(t, "web"))
			}
			id := g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": v1["image"]})
			fired := g.crashAt(c.point)
			g.approveOnly(t, g.key, id)
			g.wait()
			g.s.cfg.SealCrash = nil
			g.s.reconcileStart()
			if !fired() || g.rowKind(id) != c.want || fmt.Sprint(g.appRow(t, "web")) != fmt.Sprint(want) {
				t.Fatalf("fired %v: %q, row %v", fired(), g.rowKind(id), g.appRow(t, "web"))
			}
			g.s.reconcileApps()
			g.rt.take()
			g.s.appsUp()
			a, _ := accounts.LookupApp(g.s.db, 1, "web")
			if u := string(mustRead(t, filepath.Join(g.s.appUnits(a), a.User()+"-app.container"))); !g.s.appLive(a) || !strings.Contains(u, "\nImage="+want["image"]+"\n") {
				t.Errorf("after rootd's start: live %v, unit\n%s", g.s.appLive(a), u)
			}
		})
	}
}

// inLock is how many ops hold the lock of claude's app web or wait for it. One of them holds it.
func (g *gitRig) inLock() int {
	k := &g.s.appLocks
	k.mu.Lock()
	defer k.mu.Unlock()
	if l := k.m[appLockKey("claude", "web")]; l != nil {
		return l.n
	}
	return 0
}

// oneStep fails the test if another account step, as agent.add's or agent.remove's, could run beside the one that calls it.
func (g *gitRig) oneStep(t *testing.T) {
	t.Helper()
	if g.s.agentMu.TryLock() {
		g.s.agentMu.Unlock()
		t.Error("the account step ran with agentMu free")
	}
}

// #752: each op of an app holds the app's one lock from before its re-check through its RESULT. While another op holds it,
// an approved one waits, with no INTENT, and one that runs unsigned is BUSY after appWait, with no row and no INTENT. The
// re-check comes once it has the lock: a rollback that waited for a deploy finds another image, and is STALE.
func TestAppLock(t *testing.T) {
	g := newBuildRig(t)
	g.roomy(t)
	g.s.cfg.SrvDir = filepath.Join(g.dir, "srv")
	if os.Geteuid() != 0 {
		old := writeOwner
		writeOwner = func(accounts.App) (int, int) { return os.Getuid(), os.Getgid() }
		t.Cleanup(func() { writeOwner = old })
	}
	v1, _ := g.revisions(t)
	a, _ := accounts.LookupApp(g.s.db, 1, "web")
	must(t, os.MkdirAll(filepath.Join(g.s.cfg.SrvDir, a.User()), 0o700))
	wait := appWait
	appWait = 20 * time.Millisecond
	t.Cleanup(func() { appWait = wait })
	in := map[string]string{} // by op, how many were in the lock at its INTENT and at its RESULT
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if op := fmt.Sprint(r["opId"]); r["type"] == "INTENT" || r["type"] == "RESULT" {
			in[op] += fmt.Sprint(r["type"], " ", g.inLock(), " ")
		}
		return ack(r)
	}
	whole := func(id, want string) {
		t.Helper()
		if in[id] != want {
			t.Errorf("%s: ops in the app's lock at its %q, want %q", g.rowKind(id), in[id], want)
		}
	}
	const alone = "INTENT 1 RESULT 1 "

	app := map[string]any{"app": "web"}
	unlock := g.s.appLocks.lock(appLockKey("claude", "web"))
	for op, args := range map[string]map[string]any{"app.start": app, "app.stop": app, "app.restart": app,
		"file.write": {"path": "/srv/web/x", "content": "c"}, "app.deploy": {"app": "web", "context": "v2"}} {
		task, asks, intents := g.startTaskID(t), g.asks(), strings.Count(g.chain(), `"INTENT"`)
		rep := g.opIn(task, op, args)
		if op == "app.deploy" { // its context is the deployed one, so it runs unsigned, once Cedar says run
			rep = g.deploy(task, "web", "v2", "run")
		}
		if d := denialOf(t, op, args, rep); d.Code != "BUSY" || g.asks() != asks || strings.Count(g.chain(), `"INTENT"`) != intents {
			t.Errorf("%s while another op holds the lock: %s", op, d.JSON())
		}
	}
	unlock()
	for op, args := range map[string]map[string]any{"app.stop": app, "app.restart": app, "app.start": app, "file.write": {"path": "/srv/web/x", "content": "c"}} {
		rep := g.opIn(g.startTaskID(t), op, args)
		if rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
		whole(str(rep, "opId"), alone)
	}

	// an approved deploy holds the lock while it builds; the rollback of it waits, and finds another image once it has it
	g.context(t, "v3", map[string]string{"run": "#!/bin/sh\necho v3\n"})
	hold := make(chan struct{})
	back := g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": v1["image"]})
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "v3", "run"))
	g.pod.setHold(hold)
	builds := g.pod.builds
	g.approveOnly(t, g.key, d.ID)
	waitFor(t, func() bool { g.pod.mu.Lock(); defer g.pod.mu.Unlock(); return g.pod.builds > builds })
	g.approveOnly(t, g.key, back)
	waitFor(t, func() bool { return g.inLock() == 2 })
	if g.intents(back) != 0 || !strings.HasPrefix(g.rowKind(back), "ask executing ") {
		t.Errorf("a rollback during the build: %q, %d INTENTs", g.rowKind(back), g.intents(back))
	}
	g.pod.setHold(nil)
	close(hold)
	g.wait()
	whole(d.ID, "INTENT 1 RESULT 2 ") // the rollback still waits then
	if g.rowKind(d.ID) != "ask executed  -" || g.rowKind(back) != "ask refused STALE:cas_changed -" || g.intents(back) != 0 {
		t.Errorf("then: the deploy %q, the rollback %q with %d INTENTs", g.rowKind(d.ID), g.rowKind(back), g.intents(back))
	}

	for _, op := range []string{"app.rollback", "app.remove"} { // the removal last
		args := map[string]any{"app": "web"}
		if op == "app.rollback" {
			args["imageDigest"] = g.appRow(t, "web")["prevImage"]
		}
		id := g.asked(t, op, args)
		if rep := g.approve(t, id); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
		whole(id, alone)
	}
}

// #752: an unsigned deploy, whose context is the one the app runs, waits for a rollback that is under way, and then is
// BUSY: the context it would build is no longer the one a human signed last.
func TestAppDeployAfterRollback(t *testing.T) {
	g := newBuildRig(t)
	v1, _ := g.revisions(t)
	id := g.asked(t, "app.rollback", map[string]any{"app": "web", "imageDigest": v1["image"]})
	builds, task := g.pod.builds, g.startTaskID(t)
	g.s.cfg.AppHold = filepath.Join(g.dir, "app-hold") // the rollback has the lock, and waits
	must(t, os.WriteFile(g.s.cfg.AppHold, nil, 0o600))
	g.approveOnly(t, g.key, id)
	waitFor(t, func() bool { return g.inLock() == 1 })
	done := make(chan reply)
	go func() { done <- g.deploy(task, "web", "v2", "run") }()
	waitFor(t, func() bool { return g.inLock() == 2 })
	must(t, os.Remove(g.s.cfg.AppHold))
	rep := <-done
	g.wait()
	if d := denialOf(t, "app.deploy", nil, rep); g.rowKind(id) != "ask executed  -" || d.Code != "BUSY" || g.pod.builds != builds || g.appRow(t, "web")["ctx"] != v1["ctx"] {
		t.Errorf("the rollback %q, then the deploy %s, %d builds", g.rowKind(id), d.JSON(), g.pod.builds-builds)
	}
}

// queuedTeardowns are the apps whose teardown is not done.
func queuedTeardowns(t *testing.T, s *server) string {
	t.Helper()
	apps, err := accounts.Teardowns(s.db)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range apps {
		out = append(out, a.User())
	}
	return strings.Join(out, " ")
}

// #752: app.remove retires the app for good in one transaction, which takes its port tuples, both contexts' CAS holders,
// what its file writes kept and its queued triage, and nothing of the owner's other app; then its teardown: its egress and
// its serve entry go, then its ports in nft, its account (the account step also archives its data) and its run dirs. P
// names the app by its M. A new app of the name is the next M, and the deploy that was asked for the removed app runs
// nothing.
func TestAppRemove(t *testing.T) {
	x := newServeRig(t)
	g := x.buildRig
	g.s.cfg.EgressDir = filepath.Join(g.dir, "egress")
	must(t, os.MkdirAll(g.s.cfg.EgressDir, 0o755))
	egressProxy(t, g.gitRig, g.rt)
	for _, body := range []string{"one", "two"} {
		if rep := x.expose(t, "web", "tailnet", body); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	must(t, setEgress(g.gitRig, "web", "api.example.com:443"))
	if rep := g.opIn(g.startTaskID(t), "app.restart", map[string]any{"app": "web"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	a, _ := accounts.LookupApp(g.s.db, 1, "web")
	other, _ := accounts.LookupApp(g.s.db, 1, "other")
	for _, b := range []accounts.App{a, other} { // rows of each table a removal touches
		for _, q := range []string{`INSERT INTO file_writes(id, m, path, prev, kept, at) VALUES('pnd_' || ?1, ?1, '/srv/x', '` + sha("p") + `', 1, 1)`,
			`INSERT INTO cas_refs(kind, digest, holder) VALUES('file', '` + sha("p") + `', 'file:' || ?1 || ':` + sha("/srv/x") + `')`,
			`INSERT INTO onfailure_queue(unit, struct, m, owner_n, queued_at) VALUES('x.service', '{}', ?1, 1, 1)`} {
			if _, err := g.s.db.Exec(q, b.M); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	tenfold := `file:` + strconv.Itoa(a.M) + `0:` + sha("/srv/x") // another app's, whose number starts with web's
	if _, err := g.s.db.Exec(`INSERT INTO cas_refs(kind, digest, holder) VALUES('file', ?, ?)`, sha("p"), tenfold); err != nil {
		t.Fatal(err)
	}
	must(t, syncAppPorts(g.s.db, g.s.admins))
	left := func(b accounts.App) string {
		t.Helper()
		m := strconv.Itoa(b.M)
		return fmt.Sprint(g.n(t, `SELECT count(*) FROM cas_refs WHERE holder IN ('app:`+m+`', 'app:`+m+`:prev')`), " contexts, ",
			g.n(t, `SELECT count(*) FROM cas_refs WHERE holder LIKE 'file:`+m+`:%'`)+g.n(t, `SELECT count(*) FROM file_writes WHERE m=?`, b.M), " files, ",
			g.n(t, `SELECT count(*) FROM set_elements WHERE set_name='port_allow' AND element LIKE '%. `+strconv.Itoa(b.IngressPort())+`'`), " ports, ",
			g.n(t, `SELECT count(*) FROM onfailure_queue WHERE m=?`, b.M), " triage")
	}
	if left(a) != "2 contexts, 2 files, 2 ports, 1 triage" || left(other) != "0 contexts, 2 files, 2 ports, 1 triage" {
		t.Fatalf("before: web has %s, other has %s", left(a), left(other))
	}
	x.context(t, "x", map[string]string{appspec.ManifestFile: manifest("tailnet"), "run": "#!/bin/sh\necho three\n"})
	late := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "x", "run"))
	id := g.asked(t, "app.remove", map[string]any{"app": "web"})
	if b, _ := g.boundOf(t, id); fmt.Sprint(b) != fmt.Sprint(map[string]any{"app": "web", "appId": json.Number(strconv.Itoa(a.M))}) {
		t.Errorf("P binds %v", b)
	}
	runDirs := func() bool {
		_, err := os.Lstat(filepath.Join(g.s.appRun(), strconv.Itoa(a.M)))
		return err == nil
	}
	g.s.applyOS = func() error {
		g.oneStep(t)
		g.rt.call(fmt.Sprintf("os | %s, serving %d, run dirs %v", left(a), len(x.ts.urls()), runDirs()))
		return nil
	}
	x.ts.before = func(cmd string) error {
		x.locked(t, cmd)
		g.rt.call(fmt.Sprintf("tailscale %s | %s", cmd, left(a)))
		return nil
	}
	g.rt.take()
	rep := g.approve(t, id)
	gone := "0 contexts, 0 files, 0 ports, 0 triage"
	want := []string{revokes(a, "running", true), revokes(a, "retired", true), fmt.Sprintf("tailscale serve --yes --https=%d off | %s", 10000+a.M, gone),
		"refill", "os | " + gone + ", serving 0, run dirs true"}
	if got := g.rt.take(); rep["ok"] != true || !slices.Equal(got, want) {
		t.Errorf("the removal: %v; its steps:\n got %q\nwant %q", rep, got, want)
	}
	if runDirs() || queuedTeardowns(t, g.s) != "" || left(other) != "0 contexts, 2 files, 2 ports, 1 triage" || g.n(t, `SELECT count(*) FROM cas_refs WHERE holder=?`, tenfold) != 1 {
		t.Errorf("after: its run dirs %v, teardowns queued %q, other has %s", runDirs(), queuedTeardowns(t, g.s), left(other))
	}
	if _, err := accounts.AppByM(g.s.db, a.M); !errors.Is(err, accounts.ErrNoApp) {
		t.Errorf("the app after its removal: %v", err)
	}

	// a deploy asked for the removed app builds nothing, and a new app of its name is another app
	builds := g.pod.builds
	if rep := g.approve(t, late.ID); rep["ok"] == true || g.pod.builds != builds {
		t.Errorf("the deploy asked for the removed app: %v, %d builds", rep, g.pod.builds-builds)
	}
	_, b, rep := g.approved(t, "web", "ctx")
	if web, err := accounts.LookupApp(g.s.db, 1, "web"); rep["ok"] != true || b["new"] != true || err != nil || web.M != a.M+1 {
		t.Errorf("a new app of the name: %v, P binds %v, app %d (%v)", rep, b, web.M, err)
	}
}

// errInjected is an error a test injects.
var errInjected = errors.New("injected")

// removes is a serve rig whose claude can be removed, with its app web up, on the tailnet and with an egress of its own.
func removes(t *testing.T) (*serveRig, accounts.App) {
	t.Helper()
	x := newServeRig(t)
	egressProxy(t, x.gitRig, x.rt)
	must(t, os.MkdirAll(x.s.cfg.EgressDir, 0o755))
	x.s.store, x.s.nested = func(accounts.Agent, uint64) error { return nil }, func(string) ([]string, error) { return nil, nil }
	x.s.cfg.ArchiveDir = filepath.Join(x.dir, "archive")
	if rep := x.expose(t, "web", "tailnet", "one"); rep["ok"] != true {
		t.Fatal(rep)
	}
	must(t, setEgress(x.gitRig, "web", "api.example.com:443"))
	if rep := x.opIn(x.startTaskID(t), "app.restart", map[string]any{"app": "web"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	a, err := accounts.LookupApp(x.s.db, 1, "web")
	if err != nil {
		t.Fatal(err)
	}
	return x, a
}

// #752: a removal whose transaction fails leaves the app as it was, with its egress on again if it runs. Once the app is
// retired it is gone for good: a step of its teardown that fails fails the op, and the approver reads which one; the app
// stays in the queue, and rootd's next start runs its whole teardown again. agent.remove's teardown of its apps is the
// same one, but only the account step, which is also the agent's own, fails the agent's removal.
func TestAppRemoveFails(t *testing.T) {
	steps := map[string]func(x *serveRig) (mend func()){
		"serve": func(x *serveRig) func() {
			before := x.ts.before
			x.ts.before = func(string) error { return errInjected }
			return func() { x.ts.before = before }
		},
		"nft": func(x *serveRig) func() {
			refill := x.s.refillPorts
			x.s.refillPorts = func() error { return errInjected }
			return func() { x.s.refillPorts = refill }
		},
		"account": func(x *serveRig) func() {
			step := x.s.applyOS
			x.s.applyOS = func() error { return errInjected }
			return func() { x.s.applyOS = step }
		},
	}
	for step, fail := range steps {
		for _, op := range []string{"app.remove", "agent.remove"} {
			t.Run(op+" "+step, func(t *testing.T) {
				x, a := removes(t)
				mend := fail(x)
				if op == "app.remove" {
					id := x.asked(t, op, map[string]any{"app": "web"})
					rep := x.approve(t, id)
					if why := str(rep, "error"); rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" ||
						!strings.Contains(why, a.User()+" is removed for good") || !strings.Contains(why, errInjected.Error()) {
						t.Errorf("the removal: %v", rep)
					}
				} else if rep := agentCall(x.s, op, "claude"); rep["ok"] != (step != "account") {
					t.Errorf("the removal: %v", rep)
				}
				if _, err := accounts.AppByM(x.s.db, a.M); !errors.Is(err, accounts.ErrNoApp) || !slices.Contains(strings.Fields(queuedTeardowns(t, x.s)), a.User()) {
					t.Errorf("then the app: %v, teardowns queued %q", err, queuedTeardowns(t, x.s))
				}
				x.s.appsUp() // one that fails again keeps it queued
				if !slices.Contains(strings.Fields(queuedTeardowns(t, x.s)), a.User()) {
					t.Error("a teardown that failed again left the queue")
				}
				mend()
				x.rt.take()
				was := len(x.stepsNow())
				x.s.appsUp()
				_, err := os.Lstat(filepath.Join(x.s.appRun(), strconv.Itoa(a.M)))
				if got := x.stepsNow()[was:]; queuedTeardowns(t, x.s) != "" || len(x.ts.urls()) != 0 || !errors.Is(err, os.ErrNotExist) || !slices.Equal(got, []string{"os"}) ||
					!slices.Contains(x.rt.take(), "refill") {
					t.Errorf("rootd's next start: account steps %q, teardowns queued %q, serving %q, its run dirs %v", got, queuedTeardowns(t, x.s), x.ts.urls(), err)
				}
			})
		}
	}

	for _, state := range []string{"running", "stopped"} {
		x, a := removes(t)
		want := []string{revokes(a, state, state == "running"), registers(a, state, "[api.example.com:443]")}
		if state == "stopped" { // it has no egress to get back
			if rep := x.opIn(x.startTaskID(t), "app.stop", map[string]any{"app": "web"}); rep["ok"] != true {
				t.Fatal(rep)
			}
			want = want[:1]
		}
		row := x.appRow(t, "web")
		if _, err := x.s.db.Exec(`CREATE TRIGGER no_retire BEFORE UPDATE ON apps WHEN NEW.state='retired' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
			t.Fatal(err)
		}
		id := x.asked(t, "app.remove", map[string]any{"app": "web"})
		x.rt.take()
		if rep, got := x.approve(t, id), x.rt.take(); rep["state"] != "failed" || !slices.Equal(got, want) || fmt.Sprint(x.appRow(t, "web")) != fmt.Sprint(row) ||
			x.s.appLive(a) != (state == "running") || queuedTeardowns(t, x.s) != "" {
			t.Errorf("a removal of a %s app whose transaction fails: %v, steps %q, row %v, teardowns queued %q", state, rep, got, x.appRow(t, "web"), queuedTeardowns(t, x.s))
		}
	}
}

// #752: rootd stops within a removal. After the transaction, the app is gone and its teardown is queued: whichever comes
// first at the next start, the apps' step or the sweep, runs it once, and the removal is executed. Before it nothing is
// gone: the removal failed, and the app comes back up. While the quota fence is up, or another op holds the app's lock,
// neither is settled.
func TestAppRemoveCrash(t *testing.T) {
	wait := appWait
	appWait = 20 * time.Millisecond
	t.Cleanup(func() { appWait = wait })
	for _, c := range []struct{ point, want string }{{"app.remove.retired", "ask executed  -"}, {"pending.intent", "ask failed EFFECT_FAILED -"}} {
		for _, first := range []string{"apps", "sweep"} {
			t.Run(c.point+" "+first, func(t *testing.T) {
				x, a := removes(t)
				id := x.asked(t, "app.remove", map[string]any{"app": "web"})
				fired := x.crashAt(c.point)
				x.approveOnly(t, x.key, id)
				x.wait()
				x.s.cfg.SealCrash = nil
				x.s.reconcileStart()
				x.s.reconcileApps()
				gone := c.point == "app.remove.retired"
				if queued := queuedTeardowns(t, x.s); !fired() || x.rowKind(id) != "ask executing  plain" && x.rowKind(id) != "ask executing  -" || (queued == a.User()) != gone {
					t.Fatalf("fired %v; before rootd listens: %q, teardowns queued %q", fired(), x.rowKind(id), queued)
				}
				x.s.fenced.Store(true)
				if rep := x.s.reconcileRow(id); rep["retry"] != true || rep["error"] != "the quota fence is up" {
					t.Errorf("under the fence: %v", rep)
				}
				x.s.fenced.Store(false)
				unlock := x.s.appLocks.lock(appLockKey("claude", "web"))
				if rep := x.s.reconcileRow(id); rep["retry"] != true || !strings.Contains(str(rep, "error"), "another op on it runs") {
					t.Errorf("while another op holds the app's lock: %v", rep)
				}
				unlock()
				step, in := x.s.applyOS, 0 // the ops in the app's lock at the account step
				x.s.applyOS = func() error {
					x.oneStep(t)
					in = x.inLock()
					return step()
				}
				was := len(x.stepsNow())
				if first == "apps" {
					x.s.appsUp()
				}
				x.s.sweep()
				x.wait()
				if q := queuedTeardowns(t, x.s); q != "" || gone && first == "sweep" && in != 1 {
					t.Errorf("settled as %q, with teardowns queued: %q, %d ops in the app's lock", x.rowKind(id), q, in)
				}
				if first == "sweep" {
					x.s.appsUp()
				}
				_, err := accounts.AppByM(x.s.db, a.M)
				live := x.s.appLive(a) && len(x.ts.urls()) == 1
				steps := slices.DeleteFunc(slices.Clone(x.stepsNow()[was:]), func(s string) bool { return s != "os" })
				if x.rowKind(id) != c.want || queuedTeardowns(t, x.s) != "" || errors.Is(err, accounts.ErrNoApp) != gone || gone && (len(steps) != 1 || len(x.ts.urls()) != 0) || !gone && !live {
					t.Errorf("then: %q, the app %v, up %v, serving %q, account steps %q, teardowns queued %q", x.rowKind(id), err, live, x.ts.urls(), steps, queuedTeardowns(t, x.s))
				}
			})
		}
	}

	// a teardown that fails in the sweep fails the removal, and rootd's next start runs it again
	x, a := removes(t)
	id := x.asked(t, "app.remove", map[string]any{"app": "web"})
	fired := x.crashAt("app.remove.retired")
	x.approveOnly(t, x.key, id)
	x.wait()
	x.s.cfg.SealCrash = nil
	step := x.s.applyOS
	x.s.applyOS = func() error { return errInjected }
	x.s.sweep()
	x.wait()
	if !fired() || x.rowKind(id) != "ask failed EFFECT_FAILED -" || queuedTeardowns(t, x.s) != a.User() {
		t.Errorf("a teardown that fails in the sweep: fired %v, %q, teardowns queued %q", fired(), x.rowKind(id), queuedTeardowns(t, x.s))
	}
	x.s.applyOS = step
	if x.s.appsUp(); queuedTeardowns(t, x.s) != "" {
		t.Errorf("after rootd's next start, teardowns queued %q", queuedTeardowns(t, x.s))
	}
}

// boundApp finds the app P binds by its number, and only while it is live and has the owner and the name P has for it.
func TestBoundApp(t *testing.T) {
	g := newGitRig(t)
	web := testApp(t, g.s.db, "claude", "web")
	testApp(t, g.s.db, "codex", "web")
	for _, c := range []struct {
		agent, app string
		m          int
		ok         bool
	}{{"claude", "web", web.M, true}, {"codex", "web", web.M, false}, {"claude", "blog", web.M, false}, {"claude", "web", 999, false}, {"claude", "web", 0, false}} {
		p := pendingP{P: approval.P{Name: "app.remove", Agent: c.agent}, args: map[string]any{"app": c.app}, bound: map[string]any{"app": c.app, "appId": json.Number(strconv.Itoa(c.m))}}
		if a, err := g.s.boundApp(p); (err == nil) != c.ok || err != nil && !errors.Is(err, accounts.ErrNoApp) || c.ok && a.M != web.M {
			t.Errorf("%s's %s, app %d: %v, %v", c.agent, c.app, c.m, a, err)
		}
	}
}

// agent.remove takes no app's lock, so it can retire the app after an op's re-check, before its effect or while a rollback
// stops the pod: the op fails, no pod starts, and the app's teardown is agent.remove's alone.
func TestAppRetiredMidway(t *testing.T) {
	for _, c := range []struct{ op, at string }{{"app.remove", "INTENT"}, {"app.rollback", "INTENT"}, {"app.rollback", "stop"}} {
		t.Run(c.op+" at its "+c.at, func(t *testing.T) {
			g := newBuildRig(t)
			v1, _ := g.revisions(t)
			args := map[string]any{"app": "web"}
			if c.op == "app.rollback" {
				args["imageDigest"] = v1["image"]
			}
			id := g.asked(t, c.op, args)
			retire := func() {
				if _, err := accounts.Retire(g.s.db, "claude", time.Now(), nil); err != nil {
					t.Error(err)
				}
				g.rt.take()
			}
			if ack := g.s.audit; c.at == "INTENT" {
				g.s.audit = func(r map[string]any) error {
					if r["type"] == "INTENT" && r["opId"] == id {
						retire()
					}
					return ack(r)
				}
			} else {
				g.rt.onStop = retire
			}
			rep := g.approve(t, id)
			for _, l := range g.rt.take() {
				if strings.Contains(l, " start ") {
					t.Errorf("then rootd ran %q", l)
				}
			}
			if rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || queuedTeardowns(t, g.s) == "" || g.n(t, `SELECT count(*) FROM onfailure_queue`) != 0 {
				t.Errorf("%v, teardowns queued %q", rep, queuedTeardowns(t, g.s))
			}
		})
	}
}

// #752: a removal is refused with nothing done while the quota fence is up, BUSY, and once the app is gone, by whoever
// removed it.
func TestAppRemoveRefusals(t *testing.T) {
	g := newBuildRig(t)
	id, two := g.asked(t, "app.remove", map[string]any{"app": "other"}), g.asked(t, "app.remove", map[string]any{"app": "other"})
	g.s.fenced.Store(true)
	rep := g.approve(t, id)
	g.s.fenced.Store(false)
	if a, err := accounts.LookupApp(g.s.db, 1, "other"); rep["state"] != "refused" || rep["reason"] != "BUSY" || err != nil || a.State != "stopped" || g.intents(id) != 0 {
		t.Errorf("under the fence: %v, the app %v (%v)", rep, a.State, err)
	}
	three := g.asked(t, "app.remove", map[string]any{"app": "other"})
	if rep := g.approve(t, two); rep["ok"] != true {
		t.Fatal(rep)
	}
	if rep := g.approve(t, three); rep["state"] != "refused" || rep["reason"] != "NOT_FOUND_OR_NOT_OWNED" || g.intents(three) != 0 {
		t.Errorf("a removed app's: %v", rep)
	}
}

// adminApps sends admin op op with args {agent, app}.
func (g *gitRig) adminApps(op, agent, app string) reply {
	return g.s.admin(request{Op: op, Args: json.RawMessage(jsonOf(map[string]any{"agent": agent, "app": app}))}, peer{uid: uint32(os.Getuid())})
}

// #752: apps.remove on rootd-admin.sock is a human's removal of any agent's app: a P with no task, which names the human
// and no phone can sign, and an approver's signature runs the same effect as for an agent's own ask. No such agent or
// app is one answer, and makes no P.
func TestAppsRemove(t *testing.T) {
	g := newBuildRig(t)
	g.s.cfg.SrvDir = filepath.Join(g.dir, "srv")
	b := otherApp(t, g.gitRig, "codex", "web")
	rep := g.adminApps("apps.remove", "codex", "web")
	id := str(rep, "pending")
	var task, agent, human string
	g.s.db.QueryRow(`SELECT task, agent, coalesce(human, '') FROM pending WHERE id=?`, id).Scan(&task, &agent, &human)
	bound, _ := g.boundOf(t, id)
	me, _ := user.Current()
	if rep["ok"] != true || task != "" || agent != "codex" || human != me.Username || g.s.eligible(g.s.db, id) ||
		fmt.Sprint(bound) != fmt.Sprint(map[string]any{"app": "web", "appId": json.Number(strconv.Itoa(b.M))}) {
		t.Fatalf("apps.remove: %v; its P: task %q agent %q human %q, binds %v", rep, task, agent, human, bound)
	}
	if rep := g.approve(t, id); rep["state"] != "executed" || g.body("INTENT", id)["origin"] != "admin" || queuedTeardowns(t, g.s) != "" {
		t.Errorf("approved: %v, its INTENT %v", rep, g.body("INTENT", id))
	}
	asks := g.asks()
	for _, c := range [][2]string{{"codex", "web"}, {"codex", "nosuch"}, {"nobody", "a"}} {
		if rep := g.adminApps("apps.remove", c[0], c[1]); rep["ok"] == true || rep["reason"] != "not_found" ||
			rep["error"] != "apps.remove: no agent "+c[0]+" with an app "+c[1] {
			t.Errorf("%v: %v", c, rep)
		}
	}
	if rep := g.adminApps("apps.remove", "claude", "../a"); rep["ok"] == true || rep["reason"] != nil || !strings.Contains(str(rep, "error"), "/app") {
		t.Errorf("a name outside the grammar: %v", rep)
	}
	if g.asks() != asks {
		t.Error("a refused apps.remove made a P")
	}
}

// #752: apps.list is every live app on the box, each with its owner, name, M, state, image, previous image and where the
// tailnet has it, which a human reads and no agent does. It reads Tailscale once, and only when an app is exposed; with
// tailscaled down no app has an address.
func TestAppsList(t *testing.T) {
	x := newServeRig(t, "tag:a")
	reads := 0
	x.s.tsCLI = func(d time.Duration, args ...string) ([]byte, error) {
		if args[0] == "status" {
			reads++
		}
		return x.ts.run(d, args...)
	}
	list := func() string { return jsonOf(x.s.admin(request{Op: "apps.list"}, peer{})) }
	app := func(owner, name string, m int, state, image, previous, url string) map[string]any {
		return map[string]any{"owner": owner, "name": name, "m": m, "state": state, "image": image, "previous": previous, "exposureURL": url}
	}
	rig := []map[string]any{app("claude", "a", 1, "stopped", "", "", ""), app("claude", "claude", 2, "stopped", "", "", ""), app("claude", "other", 3, "stopped", "", "", "")}
	if got, want := list(), jsonOf(reply{"ok": true, "apps": rig}); got != want || reads != 0 {
		t.Errorf("no app exposed:\n got %s\nwant %s\n%d reads of Tailscale", got, want, reads)
	}
	for i, c := range [][2]string{{"web", "tailnet"}, {"api", "service"}, {"web", "tailnet"}} {
		if rep := x.expose(t, c[0], c[1], strconv.Itoa(i)); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	theirs := otherApp(t, x.gitRig, "codex", "web")
	web, api := x.appRow(t, "web"), x.appRow(t, "api")
	if rep := x.approve(t, x.asked(t, "app.remove", map[string]any{"app": "a"})); rep["ok"] != true {
		t.Fatal(rep)
	}
	for _, down := range []bool{false, true} {
		x.ts.down = down
		urls := []string{"https://" + tsBox + ":10004", "https://claude-api.tail1234.ts.net"}
		if down {
			urls = []string{"", ""}
		}
		reads = 0
		want := jsonOf(reply{"ok": true, "apps": append(slices.Clone(rig[1:]), app("claude", "web", 4, "running", web["image"], web["prevImage"], urls[0]),
			app("claude", "api", 5, "running", api["image"], "", urls[1]), app("codex", "web", theirs.M, "stopped", "", "", ""))})
		if got := list(); got != want || reads != 1 || web["prevImage"] == "" {
			t.Errorf("tailscaled down %v:\n got %s\nwant %s\n%d reads of Tailscale", down, got, want, reads)
		}
	}
}

// #752: apps.stop stops any agent's app as app.stop does, for a human. It never waits for auditd: with auditd down the app
// stops, and its INTENT and RESULT, origin admin, reach auditd in that order once it is back. It holds the app's lock, so
// a build makes it busy after appWait, and under the quota fence it does nothing.
func TestAppsStop(t *testing.T) {
	g := newBuildRig(t)
	g.s.tasks.audit = g.s.audit
	if _, _, rep := g.approved(t, "web", "ctx"); rep["ok"] != true {
		t.Fatal(rep)
	}
	a, _ := accounts.LookupApp(g.s.db, 1, "web")
	queued := func() int { return g.n(t, `SELECT count(*) FROM audit_outbox`) }
	state := func() string { return g.appRow(t, "web")["state"] }
	wait := appWait
	appWait = 20 * time.Millisecond
	t.Cleanup(func() { appWait = wait })

	unlock := g.s.appLocks.lock(appLockKey("claude", "web"))
	if rep := g.adminApps("apps.stop", "claude", "web"); rep["ok"] == true || rep["reason"] != "busy" {
		t.Errorf("during a build: %v", rep)
	}
	unlock()
	g.s.fenced.Store(true)
	if rep := g.adminApps("apps.stop", "claude", "web"); rep["ok"] == true || rep["reason"] != "quota_fence" {
		t.Errorf("under the fence: %v", rep)
	}
	g.s.fenced.Store(false)
	for _, c := range [][2]string{{"claude", "nosuch"}, {"nobody", "web"}} {
		if rep := g.adminApps("apps.stop", c[0], c[1]); rep["ok"] == true || rep["reason"] != "not_found" {
			t.Errorf("%v: %v", c, rep)
		}
	}
	if state() != "running" || !g.s.appLive(a) || strings.Contains(g.chain(), `"name":"apps.stop"`) || queued() != 0 {
		t.Fatalf("a refused apps.stop: the app %s, live %v, %d records queued", state(), g.s.appLive(a), queued())
	}

	up := g.s.tasks.audit
	g.s.tasks.audit = func(map[string]any) error { return errors.New("connect: connection refused") }
	in := 0 // the ops in the app's lock as its pod stops
	g.rt.onStop = func() { in = g.inLock() }
	rep := g.adminApps("apps.stop", "claude", "web")
	g.rt.onStop = nil
	id := str(rep, "opId")
	if rep["ok"] != true || !ids.Is(ids.Op, id) || state() != "stopped" || g.s.appLive(a) || queued() != 2 || in != 1 {
		t.Errorf("with auditd down: %v, the app %s, live %v, %d records queued, %d ops in its lock", rep, state(), g.s.appLive(a), queued(), in)
	}
	g.s.tasks.outMu.Lock() // no drain of its own still runs with the auditd that is down
	g.s.tasks.audit = up
	g.s.tasks.outMu.Unlock()
	g.s.tasks.drainAudit()
	intent := g.body("INTENT", id)
	if i, r := strings.Index(g.chain(), g.record("INTENT", id)), strings.Index(g.chain(), g.record("RESULT", id)); queued() != 0 || intent["name"] != "apps.stop" ||
		intent["origin"] != "admin" || jsonOf(intent["args"]) != `{"agent":"claude","app":"web"}` || g.body("RESULT", id)["status"] != "executed" || i > r {
		t.Errorf("once auditd is back: %d records queued, INTENT %v, RESULT %v", queued(), intent, g.body("RESULT", id))
	}

	// a stop that fails says so, in the audit too, and leaves the row stopped, for rootd's next start to finish
	if rep := g.opIn(g.startTaskID(t), "app.start", map[string]any{"app": "web"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	pod := filepath.Join(g.s.appUnits(a), a.User()+".pod")
	must(t, os.Remove(pod))
	must(t, os.MkdirAll(filepath.Join(pod, "x"), 0o755)) // no file replaces a dir that holds one
	rep = g.adminApps("apps.stop", "claude", "web")
	id = str(rep, "opId")
	waitFor(t, func() bool { return queued() == 0 })
	if rep["ok"] == true || !strings.Contains(str(rep, "error"), a.User()+".pod") || g.body("RESULT", id)["status"] != "failed" || state() != "stopped" {
		t.Errorf("a stop that fails: %v, RESULT %v, the app %s", rep, g.body("RESULT", id), state())
	}

	// one that waited while the app was removed stops nothing
	appWait = 10 * time.Second
	unlock = g.s.appLocks.lock(appLockKey("claude", "web"))
	done := make(chan reply)
	go func() { done <- g.adminApps("apps.stop", "claude", "web") }()
	waitFor(t, func() bool { return g.inLock() == 2 })
	if _, err := accounts.Retire(g.s.db, "claude", time.Now(), nil); err != nil {
		t.Error(err)
	}
	g.rt.take()
	unlock()
	if rep, calls := <-done, g.rt.take(); rep["ok"] == true || str(rep, "opId") != "" || len(calls) != 0 {
		t.Errorf("a stop of an app removed meanwhile: %v, calls %q", rep, calls)
	}
}

// #752: while auditd refuses an op's INTENT for now, the RESULT queued behind it waits, since auditd takes none without its
// INTENT and one it refuses for good is dropped; the records of other ops go on.
func TestDrainAuditOrder(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got []string
	full := true
	ts := &tasks{db: db, audit: func(r map[string]any) error {
		rec := fmt.Sprint(r["type"], " ", r["opId"])
		if full && (rec == "INTENT one" || rec == "ALERT <nil>") {
			return &auditNACK{code: audit.CodeUnavailable}
		}
		got = append(got, rec)
		return nil
	}, query: auditAnswers}
	for _, r := range [][2]string{{"INTENT", "one"}, {"RESULT", "one"}, {"INTENT", "two"}, {"RESULT", "two"}} {
		must(t, queueAudit(db, map[string]any{"type": r[0], "opId": r[1]}))
	}
	must(t, queueAudit(db, map[string]any{"type": "ALERT", "reason": "x"})) // of no op, as the next one is
	must(t, queueAudit(db, map[string]any{"type": "WRITER_DEL", "holder": "task:x"}))
	ts.drainAudit()
	if want := []string{"INTENT two", "RESULT two", "WRITER_DEL <nil>"}; !slices.Equal(got, want) {
		t.Errorf("with the first INTENT refused, auditd got %q, want %q", got, want)
	}
	got, full = nil, false
	ts.drainAudit()
	if want := []string{"INTENT one", "RESULT one", "ALERT <nil>"}; !slices.Equal(got, want) {
		t.Errorf("then %q, want %q", got, want)
	}
}
