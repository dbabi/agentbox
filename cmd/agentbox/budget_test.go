package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/keys"
)

// #1132: budget show prints what each agent spent, today beside its limit for the day, with what is held for its open requests apart, and all agents
// together. An earlier day has the agents that spent something then. The limits stand below: the ones that budgets.toml sets, and the two on money
// always, or with --all every one. A share of an agent that isn't there any more says so. It says how to change one, and how to set one for the day if
// there is none: $10 for each agent, since a request of Claude Code alone holds more than $2.56.
func TestBudgetShowPrints(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 36, 30, 0, time.UTC)
	d := now.Unix() / 86400
	cents := func(c int64) int64 { return keys.Cents(c) }
	agents := []string{"claude", "codex"}
	answer := func(limits budgets.Budgets, spend *keys.Report) []byte {
		b, err := json.Marshal(map[string]any{"ok": true, "limits": limits, "agents": agents, "spend": spend})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const prices = "The box counts tokens at the list prices that this release knows. The vendor's bill can differ.\n"
	const more = "agentbox budget show --all lists every limit. agentbox budget set NAME=N changes one.\n"
	days := []keys.DaySpend{
		{Day: d, Agent: "claude", Cost: keys.Cost{Spent: cents(123), Held: cents(48)}}, {Day: d, Agent: "codex#2", Cost: keys.Cost{Spent: 9_999_999}},
		{Day: d - 1, Agent: "claude", Cost: keys.Cost{Spent: cents(1234567)}},
	}
	for _, c := range []struct {
		name string
		line []byte
		days int
		want string
	}{
		{"a limit for the day, which an earlier day doesn't name, one agent's own share, and one of an agent that is gone", answer(budgets.Budgets{"keys.day_cap_cents": 1000,
			budgets.SharePrefix + "claude": 600, budgets.SharePrefix + "gone": 5, "cache.agent_max_bytes": 1 << 31, "cache.max_idle_days": 7},
			&keys.Report{Today: d, Days: days, May: map[string]int64{"claude": cents(600), "codex": cents(400)}}), 2,
			`Spent today, 2026-12-31 in UTC, which ends in 3 h 23 min:
  claude             $1.23 of $6.00, and $0.48 held for requests that still run
  codex              $0.00 of $4.00
  codex#2 (removed)  under $0.01
  all agents         $1.24 of $10.00, and $0.48 held for requests that still run
2026-12-30:
  claude      $12345.67
  all agents  $12345.67
` + prices + `
Limits:
  cache.agent_max_bytes        2147483648 (2.0 GiB)  size of one agent's cache of Go modules (default: 8589934592 (8.0 GiB))
  cache.max_idle_days          7                     days that a Go module stays in the cache without use (default: 30)
  keys.agent_day_share.claude  600 ($6.00)           this agent's own part of keys.day_cap_cents; the others share the rest
  keys.agent_day_share.gone    5 ($0.05)             for an agent that this box doesn't have; NAME=default takes it away
  keys.day_cap_cents           1000 ($10.00)         what all agents together may spend in a UTC day; 0 for no limit (default: 0 (no limit))
  keys.trace_cents             2000 ($20.00)         what a task and all that it starts may spend, or a session; 0 for no limit
` + more},
		{"no limit for the day, over three days", answer(budgets.Budgets{}, &keys.Report{Today: d, Days: days}), 3,
			`Spent today, 2026-12-31 in UTC, which ends in 3 h 23 min:
  claude             $1.23, and $0.48 held for requests that still run
  codex              $0.00
  codex#2 (removed)  under $0.01
  all agents         $1.24, and $0.48 held for requests that still run
2026-12-30:
  claude      $12345.67
  all agents  $12345.67
2026-12-29:
  all agents  $0.00
` + prices + `
Limits:
  keys.day_cap_cents  0 (no limit)   what all agents together may spend in a UTC day; 0 for no limit
  keys.trace_cents    2000 ($20.00)  what a task and all that it starts may spend, or a session; 0 for no limit
There is no limit for a day. This sets one of $20 for all agents together: agentbox budget set keys.day_cap_cents=2000
` + more},
	} {
		var out bytes.Buffer
		if err := printBudget(&out, c.line, c.days, false, now); err != nil || out.String() != c.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.name, err, out.String(), c.want)
		}
	}

	for n, want := range map[int]string{0: "$10 for all agents together: agentbox budget set keys.day_cap_cents=1000\n", 1: "$10 for all agents together: agentbox budget set keys.day_cap_cents=1000\n",
		4: "$40 for all agents together: agentbox budget set keys.day_cap_cents=4000\n"} {
		agents = []string{"a", "b", "c", "d"}[:n]
		var out bytes.Buffer
		if err := printBudget(&out, answer(budgets.Budgets{}, &keys.Report{Today: d}), 1, false, now); err != nil || !strings.Contains(out.String(), "\nThere is no limit for a day. This sets one of "+want) {
			t.Errorf("no limit for the day and %d agents: %v\n%s\nwant %s", n, err, out.String(), want)
		}
	}

	var out bytes.Buffer
	if err := printBudget(&out, answer(budgets.Budgets{"keys.day_cap_cents": 500, "bus.keep_days": 3}, &keys.Report{Today: d}), 1, true, now); err != nil {
		t.Fatal(err)
	}
	_, limits, _ := strings.Cut(out.String(), "Limits:\n")
	var names []string
	for l := range strings.Lines(limits) {
		f := strings.Fields(l)
		if names = append(names, f[0]); len(f) < 4 || len(l) > 180 {
			t.Errorf("the line of a limit %q", l)
		}
	}
	all := make([]string, 0, len(budgets.Defaults))
	for k := range budgets.Defaults {
		all = append(all, k)
	}
	slices.Sort(all)
	if !slices.Equal(names, all) || !strings.Contains(limits, "  days that a task's prompt and answer stay after its end (default: 7)\n") || !strings.Contains(limits, "  604800000 (7 x 24 h) ") {
		t.Errorf("--all lists\n%s", limits)
	}
}

// #1132: budget show asks rootd once, for the days that it is told to, and prints nothing of a control character that a name holds. If agentbox-keys
// doesn't say what was spent, the limits are there all the same, and the command fails and says why. Wrong arguments send nothing.
func TestBudgetShow(t *testing.T) {
	show := func(args ...string) (string, error) {
		out, err := stdout(t, func() error { return run(append([]string{"budget", "show"}, args...)) })
		return string(out), err
	}
	got := fakeAdmin(t, `{"ok":true,"limits":{},"agents":["cla\u001bude"],"spend":{"today":20818,"days":[{"day":20818,"agent":"c\u202ed","spent":10000000,"held":0}]}}`)
	out, err := show()
	if err != nil || !strings.HasPrefix(out, "Spent today, 2026-12-31 in UTC, which ends in ") || !strings.Contains(out, `  c\u202ed`) || !strings.Contains(out, `  cla\u001bude`) || strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("budget show: %v\n%s", err, out)
	}
	if out, err := show("--days", "31", "--all"); err != nil || strings.Count(out, "\n  all agents") != 31 || !strings.Contains(out, "\n  workspace.snapshots_task ") {
		t.Errorf("31 days and all limits: %v\n%s", err, out)
	}
	asked := []string{`{"days":1,"op":"budget.show"}`, `{"days":31,"op":"budget.show"}`}
	if !slices.Equal(got(), asked) {
		t.Errorf("asked %q, want %q", got(), asked)
	}
	for _, bad := range [][]string{{"--days", "0"}, {"--days", "32"}, {"--days", "x"}, {"claude"}, {"--agent", "claude"}} {
		if out, err := show(bad...); err == nil || out != "" || exitStatusOf(err) != 2 && exitStatusOf(err) != 1 {
			t.Errorf("budget show %q: %v %q", bad, err, out)
		}
	}
	if len(got()) != 2 {
		t.Errorf("wrong arguments reached rootd: %q", got()[2:])
	}

	fakeAdmin(t, `{"ok":true,"limits":{"keys.day_cap_cents":1000},"agents":["claude"],"noSpend":"service not \u001b installed"}`)
	if out, err := show(); err == nil || err.Error() != `budget show: agentbox-keys doesn't say what was spent: service not \u001b installed` || !strings.HasPrefix(out, "Limits:\n") ||
		!strings.Contains(out, "\n  keys.day_cap_cents  1000 ($10.00)") || strings.Contains(out, "Spent") || strings.Contains(out, "list prices") {
		t.Errorf("keys is down: %v\n%s", err, out)
	}
	fakeAdmin(t, `{"ok":false,"error":"budgets: line 1: unknown key x"}`)
	if out, err := show(); err == nil || exitStatusOf(err) != 1 || out != `{"ok":false,"error":"budgets: line 1: unknown key x"}`+"\n" {
		t.Errorf("a refusal: %v\n%s", err, out)
	}
}

// #1132: budget set NAME=N sends the named limits only, and prints each one's new value and the one that it had. default takes a limit back. What is
// no whole number, or stands twice, sends nothing, and neither does budget set with nothing at a terminal, which would put every limit back.
func TestBudgetSetNames(t *testing.T) {
	set := func(args ...string) (string, error) {
		out, err := stdout(t, func() error { return run(append([]string{"budget", "set"}, args...)) })
		return string(out), err
	}
	got := fakeAdmin(t, `{"ok":true,"was":{"keys.day_cap_cents":500,"keys.agent_day_share.codex":100,"keys.trace_cents":50}}`)
	out, err := set("keys.trace_cents=default", "keys.day_cap_cents=1050", "keys.agent_day_share.claude=600", "keys.agent_day_share.codex=default", "memory.digest_interval_ms=3600000", "cache.agent_max_bytes=1048576", "bus.keep_days=14")
	const want = `bus.keep_days is now 14. It was the default, 7.
cache.agent_max_bytes is now 1048576 (1.0 MiB). It was the default, 8589934592 (8.0 GiB).
keys.agent_day_share.claude is now 600 ($6.00). It was an equal part of the rest.
keys.agent_day_share.codex is now an equal part of the rest. It was 100 ($1.00).
keys.day_cap_cents is now 1050 ($10.50). It was 500 ($5.00).
keys.trace_cents is now the default, 2000 ($20.00). It was 50 ($0.50).
memory.digest_interval_ms is now 3600000 (1h0m0s). It was the default, 86400000 (1 x 24 h).
`
	if err != nil || out != want {
		t.Errorf("budget set: %v\n%s\nwant\n%s", err, out, want)
	}
	asked := `{"limits":{"bus.keep_days":14,"cache.agent_max_bytes":1048576,"keys.agent_day_share.claude":600,"keys.agent_day_share.codex":null,"keys.day_cap_cents":1050,"keys.trace_cents":null,"memory.digest_interval_ms":3600000},"op":"budget.set"}`
	if g := got(); !slices.Equal(g, []string{asked, `{"days":1,"op":"budget.show"}`}) {
		t.Errorf("asked %q, want %s and then what is left", g, asked)
	}

	for _, c := range []struct {
		args []string
		err  string
	}{
		{[]string{"keys.day_cap_cents"}, `"keys.day_cap_cents" is no NAME=N, such as keys.day_cap_cents=1000`},
		{[]string{"keys.day_cap_cents", "1000"}, `"keys.day_cap_cents" is no NAME=N`},
		{[]string{"=5"}, `"=5" is no NAME=N`},
		{[]string{"keys.day_cap_cents="}, `"keys.day_cap_cents" takes a whole number, or default`},
		{[]string{"keys.day_cap_cents=10.50"}, `"keys.day_cap_cents" takes a whole number, or default`},
		{[]string{"keys.day_cap_cents=$10"}, `"keys.day_cap_cents" takes a whole number, or default`},
		{[]string{"keys.day_cap_cents=99999999999999999999"}, `"keys.day_cap_cents" takes a whole number, or default`},
		{[]string{"keys.day_cap_cents=1", "keys.day_cap_cents=2"}, `"keys.day_cap_cents" is there twice`},
		{[]string{"keys.day_cap_cents=default", "keys.day_cap_cents=2"}, `"keys.day_cap_cents" is there twice`},
		{[]string{"--file", "budgets.toml", "keys.day_cap_cents=1"}, "NAME=N goes without --file, --task and --asks"},
		{[]string{"--task", "task_x", "--asks", "4", "keys.day_cap_cents=1"}, "NAME=N goes without --file, --task and --asks"},
		{[]string{"--asks", "4", "keys.day_cap_cents=1"}, "NAME=N goes without --file, --task and --asks"},
		{[]string{"x\x1b=5", "x"}, `"x" is no NAME=N`},
	} {
		if out, err := set(c.args...); err == nil || out != "" || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("budget set %q: %v %q, want %q", c.args, err, out, c.err)
		}
	}
	// standard input that is no file to read: a terminal, or /dev/null
	saved := os.Stdin
	defer func() { os.Stdin = saved }()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	os.Stdin = null
	if out, err := set(); err == nil || out != "" || !strings.Contains(err.Error(), "expected NAME=N, such as keys.day_cap_cents=1000, or a budgets.toml with --file or on standard input. agentbox budget show --all lists the limits") {
		t.Errorf("budget set with nothing: %v %q", err, out)
	}
	if len(got()) != 2 {
		t.Errorf("wrong arguments reached rootd: %q", got()[2:])
	}
	// a pipe is a file, as before, and an empty one puts every limit back
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	io.WriteString(w, "keys.trace_cents = 7\n")
	w.Close()
	os.Stdin = r
	if _, err := set(); err != nil || got()[2] != `{"budgets":"keys.trace_cents = 7\n","op":"budget.set"}` {
		t.Errorf("a budgets.toml on standard input: %v, asked %q", err, got())
	}

	fakeAdmin(t, `{"ok":false,"error":"budgets: unknown key keys.day_cap"}`)
	if out, err := set("keys.day_cap=5"); err == nil || exitStatusOf(err) != 1 || out != `{"ok":false,"error":"budgets: unknown key keys.day_cap"}`+"\n" {
		t.Errorf("a refusal: %v\n%s", err, out)
	}
	for _, bad := range [][]string{{}, {"list"}, {"get", "keys.day_cap_cents"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"budget"}, bad...)) }); !errors.Is(err, errUsage) && (err == nil || !strings.Contains(err.Error(), "expected show or set")) {
			t.Errorf("budget %q: %v", bad, err)
		}
	}
}

// #1132: what an agent without a share of its own has depends on the day's limit: an equal part of it, or none. A limit of 0 says what 0 means, where
// that is no limit: a shell makes that of keys.day_cap_cents=$10. A small size isn't 0.0 MiB.
func TestBudgetSetWas(t *testing.T) {
	for _, c := range []struct{ was, args, want string }{
		{`{}`, "keys.agent_day_share.ga=600 keys.day_cap_cents=1000", "keys.agent_day_share.ga is now 600 ($6.00). It was off (no limit).\nkeys.day_cap_cents is now 1000 ($10.00). It was the default, 0 (no limit).\n"},
		{`{"keys.day_cap_cents":1000,"keys.agent_day_share.ga":600}`, "keys.agent_day_share.ga=default keys.day_cap_cents=0", "keys.agent_day_share.ga is now off (no limit). It was 600 ($6.00).\nkeys.day_cap_cents is now 0 (no limit). It was 1000 ($10.00).\n"},
		{`{"keys.day_cap_cents":1000,"keys.agent_day_share.ga":600}`, "keys.agent_day_share.ga=default keys.day_cap_cents=default", "keys.agent_day_share.ga is now off (no limit). It was 600 ($6.00).\nkeys.day_cap_cents is now the default, 0 (no limit). It was 1000 ($10.00).\n"},
		{`{"keys.day_cap_cents":1000}`, "keys.agent_day_share.ga=600", "keys.agent_day_share.ga is now 600 ($6.00). It was an equal part of the rest.\n"},
		{`{"keys.day_cap_cents":1000,"keys.agent_day_share.ga":600}`, "keys.agent_day_share.ga=default", "keys.agent_day_share.ga is now an equal part of the rest. It was 600 ($6.00).\n"},
		{`{}`, "keys.agent_day_share.ga=default", "keys.agent_day_share.ga is now off (no limit). It was off (no limit).\n"},
		{`{"keys.trace_cents":0}`, "keys.trace_cents=300", "keys.trace_cents is now 300 ($3.00). It was 0 (no limit).\n"},
		{`{"bus.artifact_bytes":1048575}`, "bus.artifact_bytes=1023 memory.agent_max_bytes=1024", "bus.artifact_bytes is now 1023. It was 1048575 (1024.0 KiB).\nmemory.agent_max_bytes is now 1024 (1.0 KiB). It was the default, 4194304 (4.0 MiB).\n"},
	} {
		fakeAdmin(t, `{"ok":true,"was":`+c.was+`}`)
		out, err := stdout(t, func() error { return run(append([]string{"budget", "set"}, strings.Fields(c.args)...)) })
		if err != nil || string(out) != c.want {
			t.Errorf("budget set %s: %v\n%s\nwant\n%s", c.args, err, out, c.want)
		}
	}
}

// #1132: a request of Claude Code holds what its longest answer costs, $2.56, and the price of its input until its answer is there. So the box refuses
// each one of an agent with less left today, though it has spent nothing, and budget show names that agent. budget set does after a change of a limit on
// money. What is still held counts as spent, an earlier day doesn't, and neither does a removed agent, or one with no limit for the day. A limit for one
// task that is that low counts for every agent.
func TestBudgetTooLittle(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 36, 30, 0, time.UTC)
	d := now.Unix() / 86400
	const need = 2_560_000_000 // 128,000 tokens at $20 a million
	spend := func(may map[string]int64, days ...keys.DaySpend) *keys.Report {
		return &keys.Report{Today: d, Days: days, May: may}
	}
	on := func(day int64, agent string, spent, held int64) keys.DaySpend {
		return keys.DaySpend{Day: day, Agent: agent, Cost: keys.Cost{Spent: spent, Held: held}}
	}
	const refused = "Less is left today than one request of Claude Code may cost, $2.56 and its input. So the box refuses it for: "
	const each = "keys.trace_cents is less than one request of Claude Code may cost, $2.56 and its input. So the box refuses each one.\n"
	for _, c := range []struct {
		name string
		rep  budgetReport
		want string
	}{
		{"nothing spent of $2", budgetReport{Agents: []string{"claude"}, Spend: spend(map[string]int64{"claude": keys.Cents(200)})}, refused + "claude\n"},
		{"just enough", budgetReport{Agents: []string{"claude"}, Spend: spend(map[string]int64{"claude": need})}, ""},
		{"a nanodollar less", budgetReport{Agents: []string{"claude"}, Spend: spend(map[string]int64{"claude": need - 1})}, refused + "claude\n"},
		{"two of four, by what they spent and hold", budgetReport{Agents: []string{"a", "b", "c", "d"}, Spend: spend(map[string]int64{"a": 2 * need, "b": 2 * need, "c": 2 * need, "d": 2 * need},
			on(d, "a", need+1, 0), on(d, "b", 0, need+1), on(d, "c", need/2, need/2), on(d-1, "d", 2*need, 0))}, refused + "a, b\n"},
		{"a removed agent of the same name", budgetReport{Agents: []string{"claude"}, Spend: spend(map[string]int64{"claude": need}, on(d, "claude#2", need, 0))}, ""},
		{"no limit for the day", budgetReport{Agents: []string{"claude"}, Spend: spend(nil, on(d, "claude", 90*need, 0))}, ""},
		{"a name with a control character", budgetReport{Agents: []string{"c\x1b"}, Spend: spend(map[string]int64{"c\x1b": 0})}, refused + `c\u001b` + "\n"},
		{"$2.55 for a task", budgetReport{Limits: budgets.Budgets{"keys.trace_cents": 255}, Agents: []string{"claude"}, Spend: spend(nil)}, each},
		{"$2.56 for a task", budgetReport{Limits: budgets.Budgets{"keys.trace_cents": 256}, Agents: []string{"claude"}, Spend: spend(nil)}, ""},
		{"no limit for a task", budgetReport{Limits: budgets.Budgets{"keys.trace_cents": 0}, Agents: []string{"claude"}, Spend: spend(nil)}, ""},
		{"both, and keys doesn't answer", budgetReport{Limits: budgets.Budgets{"keys.trace_cents": 1, "keys.day_cap_cents": 1}, Agents: []string{"claude"}}, each},
	} {
		if got := c.rep.tooLittle(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	// budget show has it above the limits, and budget set below what it changed
	left := `{"ok":true,"limits":{"keys.day_cap_cents":200},"agents":["claude"],"spend":{"today":20818,"days":[],"may":{"claude":2000000000}}}`
	var out bytes.Buffer
	if err := printBudget(&out, []byte(left), 1, false, now); err != nil || !strings.Contains(out.String(), "The vendor's bill can differ.\n"+refused+"claude\n\nLimits:\n") {
		t.Errorf("budget show: %v\n%s", err, out.String())
	}
	for _, c := range []struct{ arg, left, want string }{
		{"keys.day_cap_cents=200", left, "keys.day_cap_cents is now 200 ($2.00). It was the default, 0 (no limit).\n" + refused + "claude\n"},
		{"keys.day_cap_cents=200", `{"ok":false,"error":"busy"}`, "keys.day_cap_cents is now 200 ($2.00). It was the default, 0 (no limit).\n"},
		{"keys.day_cap_cents=200", "no JSON", "keys.day_cap_cents is now 200 ($2.00). It was the default, 0 (no limit).\n"},
		{"bus.keep_days=8", left, "bus.keep_days is now 8. It was the default, 7.\n"},
	} {
		got := fakeAdminFunc(t, func(line string) string {
			if strings.Contains(line, "budget.show") {
				return c.left + "\n"
			}
			return `{"ok":true,"was":{}}` + "\n"
		})
		b, err := stdout(t, func() error { return run([]string{"budget", "set", c.arg}) })
		if err != nil || string(b) != c.want || (len(got()) == 2) != strings.HasPrefix(c.arg, "keys.") {
			t.Errorf("budget set %s: %v\n%s\nwant\n%s\nasked %q", c.arg, err, b, c.want, got())
		}
	}
}

// #1132: a price rounds to whole cents. What is under one says so, since a small request isn't free.
func TestDollars(t *testing.T) {
	for n, want := range map[int64]string{0: "$0.00", 1: "under $0.01", 9_999_999: "under $0.01", 10_000_000: "$0.01", 14_999_999: "$0.01", 15_000_000: "$0.02",
		995_000_000: "$1.00", 1_230_000_000: "$1.23", 100_000_000_000: "$100.00", 9223372036854775807: "$9223372036.85"} {
		if got := dollars(n); got != want {
			t.Errorf("%d nanodollars: %s, want %s", n, got, want)
		}
	}
	for _, c := range []struct {
		k    string
		v    int64
		want string
	}{{"keys.trace_cents", 0, "0 (no limit)"}, {"alerts.task_ends_hour", 0, "0"}, {"cas.max_bytes", 0, "0"}, {"keys.trace_cents", 5, "5 ($0.05)"}, {"keys.day_cap_cents", 922337203685, "922337203685 ($9223372036.85)"}, {"bus.keep_days", 30, "30"},
		{"bus.artifact_bytes", 1536, "1536 (1.5 KiB)"}, {"cas.max_bytes", 3 << 29, "1610612736 (1.5 GiB)"}, {"memory.bound_stale_ms", 90_000, "90000 (1m30s)"}} {
		if got := limitOf(c.k, c.v); got != c.want {
			t.Errorf("%s at %d: %s, want %s", c.k, c.v, got, c.want)
		}
	}
	if fmt.Sprint(costText(nil, nil)) != "" {
		t.Error("a task with no cost has a text")
	}
}
