package policy

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

var update = flag.Bool("update", false, "rewrite testdata/outcomes.golden")

const goldenFile = "testdata/outcomes.golden"

// The golden's agents: the executor a, its parent p, grandparent g and the two before them, f and e, another agent o, and
// the human h. A chain has at most five agents (hop-limit).
var goldenChains = [][]string{
	{"agent:a"},
	{"human:h", "agent:a"},
	{"human:h", "agent:p", "agent:a"},
	{"human:h", "agent:g", "agent:p", "agent:a"},
	{"human:h", "agent:f", "agent:g", "agent:p", "agent:a"},
	{"human:h", "agent:e", "agent:f", "agent:g", "agent:p", "agent:a"},
}

// ctxNames are the five contexts: clean, tainted, bound (tainted and workspaceBound), risk (riskEscalated) and broke
// (budgetLeftCents 0).
var ctxNames = []string{"clean", "tainted", "bound", "risk", "broke"}

// goldenCustom is the fixed custom set: a Safe ask, a forbid on another agent's tasks, a forbid on the parent alone and one
// on the first agent of the longest chain, a Read and a Coordination ask, a shorter hop limit and a forbid on another agent's
// app.
const goldenCustom = `@id("no-tainted-repo-create") forbid(principal, action == Agentbox::Action::"repo.create", resource) when { context.tainted && !context.approved };
@id("no-foreign-tasks") forbid(principal, action in [Agentbox::Action::"bus.task.get", Agentbox::Action::"bus.task.cancel"], resource is Agentbox::Task)
  when { resource has executor && resource.executor == Agentbox::Agent::"o" };
@id("parent-no-push") forbid(principal == Agentbox::Agent::"p", action == Agentbox::Action::"repo.push", resource);
@id("first-no-pr") forbid(principal == Agentbox::Agent::"e", action == Agentbox::Action::"gh.pr.create", resource);
@id("review-pkg-search") forbid(principal, action == Agentbox::Action::"pkg.search", resource) unless { context.approved };
@id("review-lease-release") forbid(principal, action == Agentbox::Action::"bus.lease.release", resource) unless { context.approved };
@id("short-chains") forbid(principal, action == Agentbox::Action::"bus.task.send", resource) when { context.hop > 1 };
@id("no-deploy-other") forbid(principal, action == Agentbox::Action::"app.deploy", resource is Agentbox::App) when { resource.owner == Agentbox::Agent::"o" };
`

type variant struct {
	name string
	r    Resource
}

func agent(n string) Ref { return Ref{"Agent", n} }

func app(id, owner string, changed bool) Resource {
	return Resource{Type: "App", ID: id, Attrs: map[string]any{"owner": agent(owner), "manifestChanged": changed, "exposureChanged": false}}
}

func srvPath(p string, app Resource) Resource {
	r := Resource{Type: "Path", ID: "a/" + p, Attrs: map[string]any{"path": p}}
	if app.Type != "" {
		r.Attrs["app"] = app
	}
	return r
}

func memScope(s string) Resource { r, _ := scope("memory.read", s); return r[0] }

func task(id string, attrs map[string]any) Resource {
	return Resource{Type: "Task", ID: id, Attrs: attrs}
}

// variants are the golden resources of each entity type: own, the parent's and another agent's where an owner can
// differ, and the missing and odd forms the resource builder makes.
func variants(typ string) []variant {
	switch typ {
	case "Host":
		return []variant{{"host", Resource{Type: "Host", ID: hostID}}}
	case "App":
		return []variant{{"own", app("a/web", "a", false)}, {"changed", app("a/web", "a", true)}, {"parent", app("p/web", "p", false)},
			{"other", app("o/web", "o", false)}, {"missing", MissingApp("a/web")}}
	case "Path":
		return []variant{{"own", srvPath("/srv/web/x", app("a/web", "a", false))}, {"parent", srvPath("/srv/web/x", app("p/web", "p", false))},
			{"other", srvPath("/srv/web/x", app("o/web", "o", false))}, {"missing", srvPath("/srv/web/x", MissingApp("a/web"))},
			{"unclean", srvPath("/srv/web/../x", Resource{})}}
	case "Repo", "WorkspaceSnap":
		return []variant{{"own", Resource{Type: typ, ID: "a/r"}}, {"parent", Resource{Type: typ, ID: "p/r"}}, {"other", Resource{Type: typ, ID: "o/r"}}}
	case "MemoryScope":
		return []variant{{"own", memScope("agent/a")}, {"parent", memScope("agent/p")}, {"other", memScope("agent/o")},
			{"project", memScope("project/x")}, {"procedural", memScope("procedural")}}
	case "Task":
		return []variant{{"own", task("task_own", map[string]any{"executor": agent("a"), "originatorAgent": agent("p")})},
			{"sent", task("task_sent", map[string]any{"executor": agent("o"), "originatorAgent": agent("a")})},
			{"parent", task("task_parent", map[string]any{"executor": agent("p"), "originatorAgent": agent("g")})},
			{"other", task("task_other", map[string]any{"executor": agent("o"), "originatorHuman": Ref{"Human", "h"}})},
			{"board", task("task_board", map[string]any{"skill": "go"})}, {"missing", task("task_missing", nil)}}
	case "Inbox":
		return []variant{{"own", inbox("a")}, {"peer", Resource{Type: "Inbox", ID: "o", Attrs: map[string]any{"owner": agent("o"), "peers": []Ref{agent("a")}}}},
			{"other", inbox("o")}}
	case "Lease":
		return []variant{{"free", Resource{Type: "Lease", ID: "repo:x:main"}}, {"held", Resource{Type: "Lease", ID: "repo:x:main", Attrs: map[string]any{"holder": agent("a")}}},
			{"other", Resource{Type: "Lease", ID: "repo:x:main", Attrs: map[string]any{"holder": agent("o")}}}}
	case "Agent":
		return []variant{{"self", Resource{Type: "Agent", ID: "a", Attrs: map[string]any{"skills": []string{"go"}}}},
			{"other", Resource{Type: "Agent", ID: "o", Attrs: map[string]any{"skills": []string{}}}}, {"board", Resource{Type: "Agent", ID: "", Attrs: map[string]any{"skills": []string{}}}}}
	case "Package", "Unit":
		return []variant{{"one", Resource{Type: typ, ID: "x", Attrs: map[string]any{"name": "x"}}}}
	case "Generation":
		return []variant{{"one", Resource{Type: typ, ID: "7"}}}
	case "Domain":
		return []variant{{"one", Resource{Type: typ, ID: "example.com"}}}
	}
	panic("no golden variants for " + typ)
}

// delegationFor is the delegation of a task, as agentboxd reads it from the task's row: it names the task's executor.
func delegationFor(r Resource) *Delegation {
	if ex, ok := r.Attrs["executor"].(Ref); ok && r.Type == "Task" {
		return &Delegation{Task: r.ID, Executor: ex.ID}
	}
	return nil
}

func hopOf(chain []string) int64 {
	n := int64(-1)
	for _, m := range chain {
		if strings.HasPrefix(m, "agent:") {
			n++
		}
	}
	return n
}

func mustCtx(t testing.TB, approved, tainted, bound, risk bool, hop, budget int64, exec string) ops.Ctx {
	t.Helper()
	c, err := ops.NewCtx(approved, tainted, bound, risk, hop, budget, exec)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func goldenCtx(t testing.TB, name string, hop int64) ops.Ctx {
	budget := int64(1000)
	if name == "broke" {
		budget = 0
	}
	return mustCtx(t, false, name == "tainted" || name == "bound", name == "bound", name == "risk", hop, budget, "a")
}

func goldenInput(t testing.TB, op string, chain []string, c ops.Ctx, r Resource) Input {
	return Input{Op: op, Chain: chain, Ctx: c, Skills: []string{"go"}, Resource: r, Delegation: delegationFor(r)}
}

func mustLoad(t testing.TB, custom string) *Set {
	t.Helper()
	s, err := Load([]byte(custom))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// cedarOps is every Cedar action, by name.
func cedarOps() []ops.Op {
	var l []ops.Op
	for _, o := range ops.Registry {
		if o.Group != "" {
			l = append(l, o)
		}
	}
	slices.SortFunc(l, func(a, b ops.Op) int { return strings.Compare(a.Name, b.Name) })
	return l
}

// token is a Decision in the golden: run, ask:<cause>, or deny:<code>[:<what>][:<rule>].
func token(d Decision) string {
	switch d.Outcome {
	case Run:
		return "run"
	case Ask:
		return "ask:" + d.Cause
	}
	s := "deny:" + d.Code.String()
	for _, x := range []string{d.What, d.Rule} {
		if x != "" {
			s += ":" + x
		}
	}
	return s
}

func golden(t testing.TB) []byte {
	sets := []struct {
		name string
		s    *Set
	}{{"appd", mustLoad(t, "")}, {"custom", mustLoad(t, goldenCustom)}}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Authorize over every Cedar action: TestGolden. go test ./internal/policy -run TestGolden -update rewrites it.\n"+
		"# action, chain members, resource type:variant, policy set (appd: Appendix D; custom: goldenCustom beside it), then\n"+
		"# the outcome in five contexts: %s.\n", strings.Join(ctxNames, ", "))
	for _, o := range cedarOps() {
		for _, typ := range o.Resource {
			for _, v := range variants(typ) {
				for _, ch := range goldenChains {
					for _, set := range sets {
						fmt.Fprintf(&b, "%s %d %s:%s %s:", o.Name, len(ch), typ, v.name, set.name)
						for _, cn := range ctxNames {
							b.WriteString(" " + token(set.s.Authorize(goldenInput(t, o.Name, ch, goldenCtx(t, cn, hopOf(ch)), v.r))))
						}
						b.WriteByte('\n')
					}
				}
			}
		}
	}
	return b.Bytes()
}

// TestGolden pins Authorize's outcome for every action, chains of 1 to 6 members, the five contexts and each golden
// resource, with Appendix D alone and with the fixed custom set: cedar-go's x/exp packages have no API guarantee, so
// any change in an outcome shows here.
func TestGolden(t *testing.T) {
	got := golden(t)
	if *update {
		if err := os.WriteFile(goldenFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, want) {
		return
	}
	g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	n := 0
	for i := 0; i < max(len(g), len(w)) && n < 10; i++ {
		gl, wl := line(g, i), line(w, i)
		if gl != wl {
			t.Errorf("%s:%d:\n got %s\nwant %s", filepath.Base(goldenFile), i+1, gl, wl)
			n++
		}
	}
	t.Fatalf("%s is stale (%d lines, want %d): if the change is meant, rerun with -update", goldenFile, len(g), len(w))
}

func line(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return "(none)"
}
