package budgets

import (
	"maps"
	"strings"
	"testing"
)

// m8Seed sets each of milestone 8's keys (#949), and TestParseSeed shows that Parse takes it.
const m8Seed = "bus.messages_day = 100000\nbus.artifact_bytes = 0\nbus.keep_days = 365\nmemory.agent_max_rows = 1\n" +
	"memory.agent_max_bytes = 16777216\nmemory.bound_max_per_epoch = 0\nmemory.bound_stale_ms = 60000\nmemory.digest_interval_ms = 0"

func TestParseSeed(t *testing.T) {
	if b, err := Parse(m8Seed); err != nil || len(b) != 8 {
		t.Errorf("%v, %v", b, err)
	}
}

// FuzzParse: whatever budgets.toml holds, Parse refuses it or returns only known keys, each within its range, whose
// Render parses back to the same values; With gives the same budgets from none, and none from them (#1132); and the day
// shares they give, for their share agents and one more, never sum above the box cap or go negative (#349, #361).
func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "# caps\n", "cache.agent_max_bytes = 1048576\n\nkeys.day_cap_cents=1000\nkeys.agent_day_share.ga = 600\n",
		"keys.day_cap_cents = 922337203685\nkeys.agent_day_share.ga = 922337203685", "cache.max_idle_days = 36500",
		"disk.reserve_bytes = 1125899906842624", "ask.per_task = 10\nask.per_daemon_task = 0", "ask.per_task = 11",
		"keys.day_cap_cents = 100\nkeys.agent_day_share.ga = 60\nkeys.agent_day_share.gb = 41", "keys.agent_day_share.ga = 1",
		"keys.day_cap_cents = 100\nkeys.agent_day_share.ga = 4611686018427387904\nkeys.agent_day_share.gb = 4611686018427387904",
		"cache.agent_max_bytes = 1\ncache.agent_max_bytes = 2", "[cache]\nagent_max_bytes = 1", "cache.agent_max_bytes = 1.5",
		"cache.agent_max_bytes = 99999999999999999999", "keys.agent_day_share.Bad = 1\nkeys.day_cap_cents = 10",
		"git.push_bytes_day = 0\r\ngit.gh_reads_hour = 100\r\n", "  keys.trace_cents\t=\t2000  ", "ask.unknown = 1",
		// #736: milestone 7's keys, in and out of their ranges
		"kernel.stale_alert_days = 7\nkernel.stale_deny_days = 14", "kernel.stale_deny_days = 91", "workspace.snapshots_task = 11",
		"cas.max_bytes = 0\nos.plan_max_bytes = 2147483648\ndeploy.ctx_max_bytes = 536870912\nonfailure.tasks_per_day = 5",
		// #949: milestone 8's keys, in their ranges and below them
		m8Seed, "bus.keep_days = 0", "memory.bound_stale_ms = 59999", "memory.digest_interval_ms = 59999", "bus.messages_day = -1"} {
		f.Add(s)
	}
	f.Add(Budgets{"keys.day_cap_cents": 900, SharePrefix + "ga": 500, "ask.agent_24h": 20}.Render())
	f.Fuzz(func(t *testing.T, s string) {
		b, err := Parse(s)
		if err != nil {
			return
		}
		var agents []string
		for k, v := range b {
			a, share := strings.CutPrefix(k, SharePrefix)
			if _, known := Defaults[k]; !known && !(share && reAgent.MatchString(a)) {
				t.Fatalf("%q: unknown key %s", s, k)
			}
			if v < 0 || !inRange(k, v) {
				t.Fatalf("%q: %s = %d, out of range", s, k, v)
			}
			if share {
				agents = append(agents, a)
			}
		}
		if again, err := Parse(b.Render()); err != nil || !maps.Equal(again, b) {
			t.Fatalf("%q: Render %q parses to %v, %v", s, b.Render(), again, err)
		}
		all, none := map[string]*int64{}, map[string]*int64{}
		for k, v := range b {
			all[k], none[k] = &v, nil
		}
		if made, err := (Budgets{}).With(all); err != nil || !maps.Equal(made, b) {
			t.Fatalf("%q: With makes %v, %v", s, made, err)
		}
		if left, err := b.With(none); err != nil || len(left) > 0 {
			t.Fatalf("%q: With leaves %v, %v", s, left, err)
		}
		sh, err := b.Shares(append(agents, "zz"))
		if err != nil {
			t.Fatalf("%q: Shares: %v", s, err)
		}
		sum := int64(0)
		for a, c := range sh.Agents {
			if c < 0 || sh.CapCents > 0 && c > sh.CapCents-sum {
				t.Fatalf("%q: share %s = %d, the others %d, cap %d", s, a, c, sum, sh.CapCents)
			}
			sum += c
		}
	})
}
