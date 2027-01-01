package budgets

import (
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// The strict subset: known keys and explicit shares only, integers only, no repeats; a typo never reads as a default.
func TestParse(t *testing.T) {
	b, err := Parse("# caps\ncache.agent_max_bytes = 1048576\n\nkeys.day_cap_cents=1000\nkeys.agent_day_share.ga = 600\n")
	if err != nil {
		t.Fatal(err)
	}
	if b.Get("cache.agent_max_bytes") != 1<<20 || b.Get("cache.max_idle_days") != 30 || b.Get("keys.day_cap_cents") != 1000 {
		t.Fatalf("%v", b)
	}
	for _, bad := range []string{
		"cache.agent_max_byte = 1",                     // unknown
		"cache.agent_max_bytes = -1",                   // negative
		"cache.agent_max_bytes = 1.5",                  // not an integer
		"cache.agent_max_bytes = \"1\"",                // a string
		"cache.agent_max_bytes = 99999999999999999999", // out of range
		"cache.agent_max_bytes = 1\ncache.agent_max_bytes = 2",
		"[cache]\nagent_max_bytes = 1",
		"keys.agent_day_share.Bad = 1\nkeys.day_cap_cents = 10",
		"keys.agent_day_share.ga = 1",                                                          // a share with no cap
		"keys.day_cap_cents = 100\nkeys.agent_day_share.ga = 60\nkeys.agent_day_share.gb = 41", // above the cap
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if r, err := Parse(b.Render()); err != nil || len(r) != len(b) {
		t.Fatalf("Render does not parse back: %v %v", r, err)
	}
}

// #364: each key has its own range, so no reader's arithmetic wraps. Cents stay countable in keys' nanodollars
// (922337203685 cents is the int64 limit over 1e7), idle days stay within 100 years, and sizes and counts stay at or
// below 2^50.
func TestRanges(t *testing.T) {
	for _, ok := range []string{
		"keys.day_cap_cents = 922337203685\nkeys.agent_day_share.ga = 922337203685",
		"keys.trace_cents = 922337203685",
		"cache.max_idle_days = 36500",
		"disk.reserve_bytes = 1125899906842624", // 2^50: the gocache gate's "below the reserve, nothing fills"
		"cache.task_fill_max_files = 1125899906842624",
		// #736: milestone 7's keys at their tops
		"kernel.stale_deny_days = 90", "kernel.stale_alert_days = 90", "workspace.snapshots_task = 10", "workspace.snapshots_task = 0",
		"os.plan_max_bytes = 1125899906842624", "deploy.ctx_max_bytes = 0", "cas.max_bytes = 1073741824", "onfailure.tasks_per_day = 0",
		"alerts.task_ends_hour = 10", "alerts.task_ends_hour = 0",
	} {
		if _, err := Parse(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"keys.day_cap_cents = 1000000000000", // $10 billion: keys' nanodollar share wrapped negative and refused all
		"keys.trace_cents = 922337203686",
		"keys.day_cap_cents = 100\nkeys.agent_day_share.ga = 4611686018427387904\nkeys.agent_day_share.gb = 4611686018427387904", // the sum wrapped
		"cache.max_idle_days = 36501",
		"cache.max_idle_days = 1000000", // the eviction cutoff wrapped into the future and emptied the cache
		"cache.agent_max_bytes = 1125899906842625",
		"cache.task_fill_max_files = 1125899906842625",
		"git.push_bytes_day = 2000000000000000000",
		// #736: a kernel floor a quarter behind is no floor, and each kept snapshot is a subvolume in the agent's quota
		"kernel.stale_deny_days = 91", "kernel.stale_alert_days = 91", "workspace.snapshots_task = 11",
		"os.plan_max_bytes = 1125899906842625", "cas.max_bytes = -1",
		"alerts.task_ends_hour = 11", // #136: over 240 a day could use up ntfy.sh's 250, and no other alert would wake an iPhone
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if _, err := Parse("cache.max_idle_days = 36501"); err == nil || !strings.Contains(err.Error(), "36500") {
		t.Errorf("the error names no limit: %v", err)
	}
	// the shares' sum is checked before each add, so even values Parse refuses can't wrap it below the cap
	b := Budgets{"keys.day_cap_cents": 100, SharePrefix + "ga": 1 << 62, SharePrefix + "gb": 1 << 62}
	if _, err := b.Shares([]string{"ga", "gb"}); err == nil || !strings.Contains(err.Error(), "above keys.day_cap_cents") {
		t.Errorf("two 2^62 shares under a 100 cent cap: %v", err)
	}
}

// §4.2, §5.4, App. E (#349): the ask keys and their defaults; the two task budgets are at most 10, the column's own
// range, and the other ask keys count to 2^50.
func TestAskKeys(t *testing.T) {
	want := map[string]int64{"ask.per_task": 3, "ask.per_daemon_task": 1, "ask.daemon_per_day": 5, "ask.agent_24h": 20,
		"ask.agent_ops_24h": 40, "ask.quote_items_task": 32, "ask.quote_items_trace": 64, "ask.recon_items": 24, "ask.recon_deny": 4,
		"ask.enum_deny_trace": 16, "ask.agent_recon_items_24h": 128, "ask.agent_recon_deny_24h": 32}
	var none Budgets
	for k, v := range want {
		if got := none.Get(k); got != v {
			t.Errorf("%s defaults to %d, want %d", k, got, v)
		}
	}
	for k := range Defaults {
		if _, ok := want[k]; strings.HasPrefix(k, "ask.") && !ok {
			t.Errorf("%s: an ask key this test doesn't know", k)
		}
	}
	for _, ok := range []string{"ask.per_task = 10", "ask.per_daemon_task = 0", "ask.daemon_per_day = 1125899906842624", "ask.agent_24h = 0"} {
		if _, err := Parse(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"ask.per_task = 11", "ask.per_daemon_task = 11", "ask.agent_ops_24h = 1125899906842625", "ask.per_task = -1",
		"ask.unknown = 1"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// C-G4's shares: equal by default, explicit where set with the rest split among the others, recomputed from the
// active agents; one agent's share never depends on another's spend.
func TestShares(t *testing.T) {
	b, _ := Parse("keys.day_cap_cents = 900")
	s, err := b.Shares([]string{"ga", "gb", "gc"})
	if err != nil || s.Agents["ga"] != 300 || s.Agents["gc"] != 300 {
		t.Fatalf("%+v %v", s, err)
	}
	if s, _ = b.Shares([]string{"ga", "gb"}); s.Agents["ga"] != 450 {
		t.Fatalf("after a remove: %+v", s)
	}
	b, _ = Parse("keys.day_cap_cents = 900\nkeys.agent_day_share.ga = 500\nkeys.agent_day_share.gx = 100")
	if s, _ = b.Shares([]string{"ga", "gb", "gc"}); s.Agents["ga"] != 500 || s.Agents["gb"] != 200 || s.Agents["gc"] != 200 {
		t.Fatalf("explicit: %+v", s)
	}
	if c, capped := s.Of("ga"); c != 500 || !capped {
		t.Fatal("Of")
	}
	if c, capped := s.Of("gz"); c != 0 || !capped {
		t.Fatal("an agent with no share under a cap gets 0")
	}
	if s, _ = (Budgets{}).Shares([]string{"ga"}); s.CapCents != 0 {
		t.Fatal("no cap set")
	} else if _, capped := s.Of("ga"); capped {
		t.Fatal("no cap set, but capped")
	}
	p := filepath.Join(t.TempDir(), "s.json")
	if got, err := ReadShares(p); err != nil || got.CapCents != 0 {
		t.Fatal("a missing shares file is no cap")
	}
}

// #736: milestone 7's seven keys and their defaults; cas.max_bytes 0 is 10% of the pool (#738).
func TestMilestone7Keys(t *testing.T) {
	var none Budgets
	for k, v := range map[string]int64{"os.plan_max_bytes": 2 << 30, "deploy.ctx_max_bytes": 512 << 20, "cas.max_bytes": 0,
		"workspace.snapshots_task": 3, "onfailure.tasks_per_day": 5, "kernel.stale_alert_days": 7, "kernel.stale_deny_days": 14} {
		if _, ok := Defaults[k]; !ok || none.Get(k) != v {
			t.Errorf("%s defaults to %d, want %d", k, none.Get(k), v)
		}
	}
}

// #949: the keys of the bus and memory, each with its default and its ends. A value one step outside is refused, and the
// error names both ends; every value read back differs from the default, so a key that Parse drops fails. An earlier key
// still starts at 0.
func TestMilestone8Keys(t *testing.T) {
	day := int64(24 * 3600 * 1000)
	keys := map[string][3]int64{ // the default, the smallest and the largest value
		"bus.messages_day": {500, 0, 100000}, "bus.artifact_bytes": {64 << 20, 0, 1 << 50}, "bus.keep_days": {7, 1, 365},
		"memory.agent_max_rows": {2000, 0, 20000}, "memory.agent_max_bytes": {4 << 20, 0, 16 << 20}, "memory.bound_max_per_epoch": {50, 0, 1000},
		"memory.bound_stale_ms": {7 * day, 60000, 30 * day}, "memory.digest_interval_ms": {day, 60000, 7 * day},
	}
	reads := func(k string, v int64) {
		t.Helper()
		if b, err := Parse(fmt.Sprintf("%s = %d", k, v)); err != nil || b.Get(k) != v {
			t.Errorf("%s = %d: %v, %v", k, v, b, err)
		}
	}
	// a file of the release before has none of these keys: it still parses, and each of them has its default
	old, err := Parse("# Written by budget.set (ARCHITECTURE.md App. E); replace it with `agentbox budget set`.\n" +
		"ask.per_task = 5\ncache.agent_max_bytes = 1073741824\nkeys.agent_day_share.claude = 200\nkeys.day_cap_cents = 500\n")
	if err != nil || old.Get("ask.per_task") != 5 || old.Get("keys.day_cap_cents") != 500 || old.Get("keys.trace_cents") != 2000 {
		t.Fatalf("the file of the release before reads as %v, %v", old, err)
	}
	for k, c := range keys {
		if v := old.Get(k); v != c[0] {
			t.Errorf("%s defaults to %d, want %d", k, v, c[0])
		}
		reads(k, c[1])
		reads(k, c[2])
		for _, v := range []int64{c[1] - 1, c[2] + 1} {
			_, err := Parse(fmt.Sprintf("%s = %d", k, v))
			if ends := fmt.Sprintf("%s is out of range: %d to %d", k, c[1], c[2]); err == nil || !strings.Contains(err.Error(), ends) {
				t.Errorf("%s = %d: %v, want %q", k, v, err, ends)
			}
		}
	}
	reads("memory.digest_interval_ms", 0) // no digest
	for _, v := range []string{"-1", "1"} {
		if _, err := Parse("memory.digest_interval_ms = " + v); err == nil {
			t.Errorf("memory.digest_interval_ms = %s parsed", v)
		}
	}
	if _, err := Parse("memory.bound_stale_ms = 0"); err == nil {
		t.Error("memory.bound_stale_ms = 0 parsed")
	}
	for k := range Defaults {
		if _, ok := keys[k]; !ok {
			reads(k, 0)
		}
	}
}

// #738: cas/'s limit is cas.max_bytes, and 0, its default, is 10% of the pool.
func TestCASMax(t *testing.T) {
	const G = 1 << 30
	if got := (Budgets{}).CASMax(100 * G); got != 10*G {
		t.Fatalf("the default: %d", got)
	}
	if got := (Budgets{"cas.max_bytes": G}).CASMax(100 * G); got != G {
		t.Fatalf("cas.max_bytes 1 GiB: %d", got)
	}
}

// #1132: agentbox budget show says of each key what it limits, and has no text of a key that is gone.
func TestWhat(t *testing.T) {
	for k := range Defaults {
		if What[k] == "" {
			t.Errorf("%s has no text", k)
		}
	}
	for k := range What {
		if _, ok := Defaults[k]; !ok {
			t.Errorf("%s has a text, and is no key", k)
		}
	}
}

// #1132: With changes the keys that it gets and leaves the others, and no value takes a key back to its default. It refuses a change whose
// file Parse refuses, and the budgets that it starts from never change.
func TestWith(t *testing.T) {
	type change map[string]*int64
	to := func(v int64) *int64 { return &v }
	const capKey, idle = "keys.day_cap_cents", "cache.max_idle_days"
	b := Budgets{capKey: 1000, SharePrefix + "ga": 600, idle: 40}
	was := maps.Clone(b)
	for _, c := range []struct {
		name string
		c    change
		want Budgets
		err  string // of what it refuses
	}{
		{"a new value", change{capKey: to(2000)}, Budgets{capKey: 2000, SharePrefix + "ga": 600, idle: 40}, ""},
		{"a key that the file lacks", change{"keys.trace_cents": to(50)}, Budgets{capKey: 1000, SharePrefix + "ga": 600, idle: 40, "keys.trace_cents": 50}, ""},
		{"the default by its number stays in the file", change{idle: to(30)}, Budgets{capKey: 1000, SharePrefix + "ga": 600, idle: 30}, ""},
		{"back to the default", change{idle: nil}, Budgets{capKey: 1000, SharePrefix + "ga": 600}, ""},
		{"back to the default, and it was there", change{"keys.trace_cents": nil}, was, ""},
		{"0", change{"keys.trace_cents": to(0)}, Budgets{capKey: 1000, SharePrefix + "ga": 600, idle: 40, "keys.trace_cents": 0}, ""},
		{"a second share, up to the cap", change{SharePrefix + "gb": to(400)}, Budgets{capKey: 1000, SharePrefix + "ga": 600, SharePrefix + "gb": 400, idle: 40}, ""},
		{"the share and the cap go together", change{capKey: nil, SharePrefix + "ga": nil}, Budgets{idle: 40}, ""},
		{"one share down and one up", change{SharePrefix + "ga": to(1), SharePrefix + "gb": to(999)}, Budgets{capKey: 1000, SharePrefix + "ga": 1, SharePrefix + "gb": 999, idle: 40}, ""},
		{"nothing", nil, was, ""},

		{"a typo", change{"keys.day_cap": to(1)}, nil, "unknown key keys.day_cap"},
		{"a typo, back to its default", change{"keys.day_cap": nil}, nil, "unknown key keys.day_cap"},
		{"a share of no agent", change{SharePrefix + "Bad": to(1)}, nil, "unknown key keys.agent_day_share.Bad"},
		{"no share of no agent", change{SharePrefix: nil}, nil, "unknown key keys.agent_day_share."},
		{"below its range", change{"bus.keep_days": to(0)}, nil, "bus.keep_days is out of range: 1 to 365"},
		{"below 0", change{capKey: to(-1)}, nil, "keys.day_cap_cents is out of range: 0 to 922337203685"},
		{"above its range", change{"memory.digest_interval_ms": to(1 << 60)}, nil, ", or 0 for none"},
		{"a good one beside a wrong one", change{capKey: to(5000), "bus.keep_days": to(366)}, nil, "bus.keep_days is out of range: 1 to 365"},
		{"a cap below the shares", change{capKey: to(599)}, nil, "day shares sum above keys.day_cap_cents 599"},
		{"a share past the cap", change{SharePrefix + "gb": to(401)}, nil, "day shares sum above keys.day_cap_cents 1000"},
		{"no cap, and a share stays", change{capKey: nil}, nil, "day shares need keys.day_cap_cents"},
	} {
		got, err := b.With(c.c)
		if c.err != "" {
			if err == nil || got != nil || !strings.HasPrefix(err.Error(), "budgets: ") || !strings.HasSuffix(err.Error(), c.err) {
				t.Errorf("%s: %v, %v; want %q", c.name, got, err, c.err)
			}
			// the file with these values
			n := maps.Clone(b)
			for k, v := range c.c {
				if delete(n, k); v != nil {
					n[k] = *v
				}
			}
			if _, err := Parse(n.Render()); err == nil && !maps.Equal(n, was) {
				t.Errorf("%s: Parse takes the file", c.name)
			}
		} else if err != nil || !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, %v; want %v", c.name, got, err, c.want)
		} else if p, err := Parse(got.Render()); err != nil || !maps.Equal(p, got) {
			t.Errorf("%s: as a file it is %v, %v", c.name, p, err)
		}
		if !maps.Equal(b, was) {
			t.Fatalf("%s: With changed the budgets that it starts from: %v", c.name, b)
		}
	}
	if got, err := (Budgets{}).With(change{capKey: to(7)}); err != nil || !maps.Equal(got, Budgets{capKey: 7}) {
		t.Errorf("no file yet: %v, %v", got, err)
	}
}
