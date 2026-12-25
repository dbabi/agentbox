// Package budgets is control/budgets.toml (ARCHITECTURE.md App. E): the box's caps, which the admin op budget.set
// replaces as a whole, and the per-agent LLM day shares rootd derives from it (§6.3). rootd, the proxy and keys read
// it. It takes a strict subset of TOML: one `key = <integer>` per line, each within its key's range, `#` comments and
// blank lines, and only keys this release knows.
package budgets

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Paths on the box: the file budget.set writes, and the day shares rootd computes from it and the active agents.
const (
	Path       = "/var/lib/agentbox/control/budgets.toml"
	SharesPath = "/var/lib/agentbox/control/day-shares.json"
)

// Defaults are the keys this release knows and their values when the file doesn't set them. keys.day_cap_cents 0 is
// no box cap: until the admin sets one, keys checks only the trace budgets.
var Defaults = map[string]int64{
	"cache.agent_max_bytes":      8 << 30,
	"cache.task_fill_max_bytes":  2 << 30,
	"cache.task_fill_max_files":  20000,
	"cache.agent_fill_day_bytes": 4 << 30,
	"cache.max_idle_days":        30,
	"disk.reserve_bytes":         2 << 30,
	"git.push_bytes_day":         4 << 30, // each agent's pushed bytes per UTC day (§6.3): git's CAP_REACHED{push_bytes_day}
	"git.gh_reads_hour":          100,     // each agent's gh.*.read ops per UTC hour (§6.3): the floor's CAP_REACHED{gh_reads_hour}
	"keys.day_cap_cents":         0,
	// a task tree's spend (§6.3, §7): rootd registers each task's trace with keys, which reserves against it, so a
	// delegation fan-out has one cap; $20 until budget.set changes it
	"keys.trace_cents": 2000,
	// the ask budgets and caps (§4.2, §5.4, App. E): an admin task's default budget and a daemon task's, the box-wide
	// daemon pool and the per-agent caps per rolling 24 h; the quote caps and recon alert thresholds are ask.quote's (#356)
	"ask.per_task": 3, "ask.per_daemon_task": 1, "ask.daemon_per_day": 5, "ask.agent_24h": 20, "ask.agent_ops_24h": 40,
	"ask.quote_items_task": 32, "ask.quote_items_trace": 64, "ask.recon_items": 24, "ask.recon_deny": 4, "ask.enum_deny_trace": 16,
	"ask.agent_recon_items_24h": 128, "ask.agent_recon_deny_24h": 32,
	// milestone 7's (#736), each read by its issue: an os closure's download (#739) and an app.deploy context walk
	// (#747), refused at admission past them; the cas/ limit, where 0 is 10% of the pool (#738); a task's
	// workspace.snapshot count (#30); the box's triage tasks a day (#755); and the days a booted kernel may trail the
	// newest one before an alert, then before new tasks are refused (#116)
	"os.plan_max_bytes": 2 << 30, "deploy.ctx_max_bytes": 512 << 20, "cas.max_bytes": 0, "workspace.snapshots_task": 3,
	"onfailure.tasks_per_day": 5, "kernel.stale_alert_days": 7, "kernel.stale_deny_days": 14,
	"alerts.task_ends_hour": 6, // the alerts an hour that say a task ended (#136); 0 sends none
	// milestone 8's (#949), each read by its issue: what one agent sends on the bus in a UTC day and the text it has stored
	// there, and the days a bus task stays after its end (#33); an author's facts and their bytes (#34); how many facts one
	// taint epoch may bind, 0 for none, and the age of the taint up to which a write is bound (#961); the time between two
	// digests, 0 for none (#963)
	"bus.messages_day": 500, "bus.artifact_bytes": 64 << 20, "bus.keep_days": 7,
	"memory.agent_max_rows": 2000, "memory.agent_max_bytes": 4 << 20, "memory.bound_max_per_epoch": 50,
	"memory.bound_stale_ms": 7 * dayMs, digestKey: dayMs,
}

const (
	digestKey = "memory.digest_interval_ms"
	dayMs     = 24 * 3600 * 1000
)

// SharePrefix keys an explicit day share: keys.agent_day_share.<agent>, in cents.
const SharePrefix = "keys.agent_day_share."

// ends are key's smallest and largest value. The largest keeps each reader's arithmetic from wrapping (#364): keys counts
// cents as nanodollars (1e7 a cent) in an int64, the proxy turns idle days into a time.Duration, and sizes and counts
// stop at 2^50.
func ends(key string) (least, most int64) {
	switch {
	case strings.HasPrefix(key, "keys."):
		return 0, math.MaxInt64 / 10_000_000
	case key == "cache.max_idle_days":
		return 0, 36500
	case key == "ask.per_task" || key == "ask.per_daemon_task":
		return 0, 10 // task_registry.asks_budget's own range (App. E)
	case key == "workspace.snapshots_task":
		return 0, 10 // each one a subvolume in the agent's 1/N for as long as it is kept (#30)
	case key == "kernel.stale_alert_days" || key == "kernel.stale_deny_days":
		return 0, 90 // a kernel floor a quarter behind is no floor (#116)
	case key == "alerts.task_ends_hour":
		return 0, 10 // 240 a day: ntfy.sh takes 250 a day from one address, and each of the box's alerts is one (#136)
	case key == "bus.messages_day":
		return 0, 100_000
	case key == "bus.keep_days":
		return 1, 365
	case key == "memory.agent_max_rows":
		return 0, 20_000
	case key == "memory.agent_max_bytes":
		return 0, 16 << 20 // a read takes about 27 ms for each MiB of facts (#34)
	case key == "memory.bound_max_per_epoch":
		return 0, 1000
	case key == "memory.bound_stale_ms":
		return 60_000, 30 * dayMs
	case key == digestKey:
		return 60_000, 7 * dayMs // or 0
	}
	return 0, 1 << 50
}

// inRange: v is one that key takes, so between its ends, or 0 for no digest.
func inRange(key string, v int64) bool {
	least, most := ends(key)
	return v >= least && v <= most || v == 0 && key == digestKey
}

var (
	reLine  = regexp.MustCompile(`^([a-z][a-z0-9_]*(?:\.[a-z0-9_-]+)+)[ \t]*=[ \t]*(-?[0-9]+)$`)
	reAgent = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Budgets are the values a file sets.
type Budgets map[string]int64

// Parse reads a budgets.toml. An unknown key, a repeated key, a negative or non-integer value, or any other TOML
// form is an error, so a typo never reads as a default.
func Parse(s string) (Budgets, error) {
	b := Budgets{}
	for i, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		m := reLine.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("budgets: line %d: not key = <integer>", i+1)
		}
		k := m[1]
		if _, ok := Defaults[k]; !ok && !(strings.HasPrefix(k, SharePrefix) && reAgent.MatchString(k[len(SharePrefix):])) {
			return nil, fmt.Errorf("budgets: line %d: unknown key %s", i+1, k)
		}
		v, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || !inRange(k, v) {
			least, most := ends(k)
			or0 := ""
			if k == digestKey {
				or0 = ", or 0 for none"
			}
			return nil, fmt.Errorf("budgets: line %d: %s is out of range: %d to %d%s", i+1, k, least, most, or0)
		}
		if _, dup := b[k]; dup {
			return nil, fmt.Errorf("budgets: line %d: %s is set twice", i+1, k)
		}
		b[k] = v
	}
	if s, err := b.explicit(); err != nil {
		return nil, err
	} else if c := b.Get("keys.day_cap_cents"); len(s) > 0 && c == 0 {
		return nil, errors.New("budgets: day shares need keys.day_cap_cents")
	}
	return b, nil
}

// Read reads path; a missing file is no budgets set.
func Read(path string) (Budgets, error) {
	s, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Budgets{}, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(string(s))
}

// Get is key's value, or its default.
func (b Budgets) Get(key string) int64 {
	if v, ok := b[key]; ok {
		return v
	}
	return Defaults[key]
}

// CASMax is cas/'s limit on a pool of size bytes: cas.max_bytes, where 0 is 10% of the pool (§3.2). quota applies it as
// the subvolume's exclusive limit, and binding admission counts against it (#738).
func (b Budgets) CASMax(size uint64) uint64 {
	if v := b.Get("cas.max_bytes"); v > 0 {
		return uint64(v)
	}
	return size / 10
}

// Render is the file budget.set writes: every key set, sorted.
func (b Budgets) Render() string {
	keys := make([]string, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var w strings.Builder
	w.WriteString("# Written by budget.set (ARCHITECTURE.md App. E); replace it with `agentbox budget set`.\n")
	for _, k := range keys {
		fmt.Fprintf(&w, "%s = %d\n", k, b[k])
	}
	return w.String()
}

// explicit are the explicit day shares; their sum, whatever agents exist, must not pass the box cap. Each share is
// checked against what the cap has left before it is added, so the sum can't wrap (#364).
func (b Budgets) explicit() (map[string]int64, error) {
	s, c := map[string]int64{}, b.Get("keys.day_cap_cents")
	left := c
	for k, v := range b {
		if a, ok := strings.CutPrefix(k, SharePrefix); ok {
			if c > 0 {
				if v > left {
					return nil, fmt.Errorf("budgets: day shares sum above keys.day_cap_cents %d", c)
				}
				left -= v
			}
			s[a] = v
		}
	}
	return s, nil
}

// Shares are the per-agent LLM day shares (§6.3), in cents per UTC day. CapCents 0 means no box cap. At is when rootd
// split the cap, in Unix ms: on that UTC day keys keeps each agent's spend before it (#364).
type Shares struct {
	CapCents int64            `json:"capCents"`
	Agents   map[string]int64 `json:"agents"`
	At       int64            `json:"at"`
}

// Shares splits the box day cap among the active agents: an explicit share where budget.set gave one, and the rest
// equally among the others. So one agent's spend never moves another's share; rootd recomputes them at agent.add,
// agent.remove and budget.set, and keys keeps the spend before a split made during the day.
func (b Budgets) Shares(active []string) (Shares, error) {
	c := b.Get("keys.day_cap_cents")
	sh := Shares{CapCents: c, Agents: map[string]int64{}}
	if c == 0 {
		return sh, nil
	}
	ex, err := b.explicit()
	if err != nil {
		return Shares{}, err
	}
	rest, others := c, []string{}
	for _, a := range active {
		if v, ok := ex[a]; ok {
			sh.Agents[a] = v
			rest -= v
		} else {
			others = append(others, a)
		}
	}
	for _, a := range others {
		sh.Agents[a] = rest / int64(len(others))
	}
	return sh, nil
}

// Of is agent's day share; capped is false when the box has no cap. An agent with no share under a cap gets 0.
func (s Shares) Of(agent string) (cents int64, capped bool) {
	if s.CapCents == 0 {
		return 0, false
	}
	return s.Agents[agent], true
}

// ReadShares reads the shares rootd wrote; a missing file is no box cap.
func ReadShares(path string) (Shares, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Shares{}, nil
	}
	if err != nil {
		return Shares{}, err
	}
	var s Shares
	if err := json.Unmarshal(b, &s); err != nil {
		return Shares{}, fmt.Errorf("budgets: %s: %v", path, err)
	}
	return s, nil
}

// JSON is the shares file's content.
func (s Shares) JSON() []byte {
	b, _ := json.Marshal(s)
	return append(b, '\n')
}
