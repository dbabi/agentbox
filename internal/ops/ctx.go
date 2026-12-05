package ops

import (
	"fmt"
	"iter"
	"reflect"
	"strings"
)

// Ctx is Cedar's context (Appendix D "Typed context"): one struct with every field required, and the one source of
// gen/cedar.schema's Ctx type. Only NewCtx makes a marked Ctx, and Authorize answers POLICY_ERROR for any other, so no
// map literal or zero value reaches Cedar.
type Ctx struct {
	Approved, Tainted, WorkspaceBound, RiskEscalated bool
	Hop, BudgetLeftCents                             int64
	// Executor is the task's agent, from rootd's task registry, never from the caller; an Agent entity in Cedar.
	Executor string

	made bool
}

// NewCtx is the only constructor of a marked Ctx. It takes every field, and refuses workspaceBound without tainted
// (§8: only a tainted workspace binds a write), a hop outside 0 to 4 (§7 limits) and an executor that is no agent name.
func NewCtx(approved, tainted, workspaceBound, riskEscalated bool, hop, budgetLeftCents int64, executor string) (Ctx, error) {
	switch {
	case workspaceBound && !tainted:
		return Ctx{}, fmt.Errorf("workspaceBound without tainted")
	case hop < 0 || hop > 4:
		return Ctx{}, fmt.Errorf("hop %d is outside 0 to 4", hop)
	case !reAgent.MatchString(executor):
		return Ctx{}, fmt.Errorf("executor %q is not an agent name", executor)
	}
	return Ctx{approved, tainted, workspaceBound, riskEscalated, hop, budgetLeftCents, executor, true}, nil
}

// Made reports whether NewCtx made c.
func (c Ctx) Made() bool { return c.made }

// Fields is c as Cedar's context, in field order: each key is the field's name with its first letter lowered, and each
// value a bool, an int64 or the executor's name. The schema's Ctx line comes from the same fields.
func (c Ctx) Fields() iter.Seq2[string, any] {
	return func(yield func(string, any) bool) {
		v := reflect.ValueOf(c)
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if f.IsExported() && !yield(strings.ToLower(f.Name[:1])+f.Name[1:], v.Field(i).Interface()) {
				return
			}
		}
	}
}

// ctxLine is gen/cedar.schema's Ctx type, from Ctx's fields: a bool is a Bool, an int64 a Long and a string an Agent.
func ctxLine() string {
	var f []string
	for k, v := range (Ctx{}).Fields() {
		f = append(f, k+": "+map[reflect.Kind]string{reflect.Bool: "Bool", reflect.Int64: "Long", reflect.String: "Agent"}[reflect.TypeOf(v).Kind()])
	}
	return "  type Ctx = { " + strings.Join(f, ", ") + " };\n"
}
