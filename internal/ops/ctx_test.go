package ops

import (
	"strings"
	"testing"
)

// TestCtx: NewCtx takes every field and marks its value; it refuses workspaceBound without tainted, a hop outside 0
// to 4 and a bad executor. A Ctx made any other way is unmarked. The schema's Ctx line, which comes from the struct, is
// the one Appendix D shows.
func TestCtx(t *testing.T) {
	c, err := NewCtx(true, true, true, true, 4, -1, "a")
	if err != nil || !c.Made() || !c.Approved || !c.Tainted || !c.WorkspaceBound || !c.RiskEscalated || c.Hop != 4 || c.BudgetLeftCents != -1 || c.Executor != "a" {
		t.Fatalf("NewCtx = %+v, %v", c, err)
	}
	for _, ok := range [][2]int64{{0, 0}, {4, 1 << 62}} {
		if _, err := NewCtx(false, false, false, false, ok[0], ok[1], strings.Repeat("a", 32)); err != nil {
			t.Errorf("hop %d: %v", ok[0], err)
		}
	}
	for name, err := range map[string]error{
		"workspaceBound without tainted": second(NewCtx(false, false, true, false, 0, 1, "a")),
		"hop -1":                         second(NewCtx(false, false, false, false, -1, 1, "a")),
		"hop 5":                          second(NewCtx(false, true, false, false, 5, 1, "a")),
		"no executor":                    second(NewCtx(false, false, false, false, 0, 1, "")),
		"an upper-case executor":         second(NewCtx(false, false, false, false, 0, 1, "Claude")),
		"a chain member as executor":     second(NewCtx(false, false, false, false, 0, 1, "agent:a")),
		"a 33-byte executor":             second(NewCtx(false, false, false, false, 0, 1, strings.Repeat("a", 33))),
	} {
		if err == nil {
			t.Errorf("%s: NewCtx passed", name)
		}
	}
	if (Ctx{Tainted: true, Executor: "a"}).Made() {
		t.Error("a Ctx literal is marked")
	}
	var keys []string
	for k := range c.Fields() {
		keys = append(keys, k)
	}
	if got := strings.Join(keys, " "); got != "approved tainted workspaceBound riskEscalated hop budgetLeftCents executor" {
		t.Fatalf("Fields keys: %s", got)
	}
	if got, want := ctxLine(), "  type Ctx = { approved: Bool, tainted: Bool, workspaceBound: Bool, riskEscalated: Bool, hop: Long, budgetLeftCents: Long, executor: Agent };\n"; got != want {
		t.Fatalf("Ctx line:\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(string(Generate(Registry)[CedarFile]), "namespace Agentbox {\n"+ctxLine()+"  entity Human;") {
		t.Fatal("cedar.schema doesn't open with the generated Ctx line")
	}
}

func second(_ Ctx, err error) error { return err }
