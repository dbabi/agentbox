package rootd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/keys"
	"agentbox/internal/rootd/accounts"
)

// reportWait bounds agentbox-keys' report for budget.show, which reads up to 31 days of requests. A var: tests shorten it.
var reportWait = 30 * time.Second

// ledger asks agentbox-keys, which keeps the spend ledger, and decodes what it says into out.
func ledger(req map[string]any, wait time.Duration, out any) error {
	line, err := svcLineFor("keys", req, wait)
	if err != nil {
		return err
	}
	var rep struct {
		OK    bool            `json:"ok"`
		Spend json.RawMessage `json:"spend"`
	}
	if json.Unmarshal(line, &rep) != nil || !rep.OK {
		return fmt.Errorf("refused: %.200s", bytes.TrimSpace(line))
	}
	return json.Unmarshal(rep.Spend, out)
}

// active are the names of the agents that this box has now.
func (s *server) active() ([]string, error) {
	all, err := accounts.List(s.db)
	names := []string{}
	for _, a := range all {
		if a.Active {
			names = append(names, a.Name)
		}
	}
	return names, err
}

// sharesHaveAgents refuses a new day share in limits whose agent isn't there. A name with a typo would change nobody's limit, and the answer would
// say that it did (#1132).
func (s *server) sharesHaveAgents(limits map[string]*int64) error {
	active, err := s.active()
	for _, k := range slices.Sorted(maps.Keys(limits)) {
		if a, share := strings.CutPrefix(k, budgets.SharePrefix); err == nil && share && limits[k] != nil && !slices.Contains(active, a) {
			err = fmt.Errorf("budgets: %s: there is no agent %s. agentbox agent list shows their names", k, a)
		}
	}
	return err
}

// budgetShow is the admin op budget.show{days} (#1132): the limits that budgets.toml sets, the active agents, and what each agent spent on the
// last days. If agentbox-keys doesn't say that, noSpend has the reason, and the limits stand all the same.
func (s *server) budgetShow(days int) reply {
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	active, err := s.active()
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	rep := reply{"ok": true, "limits": b, "agents": active}
	var spend keys.Report
	if err := ledger(map[string]any{"call": "spend.days", "n": days}, reportWait, &spend); err != nil {
		rep["noSpend"] = err.Error()
	} else {
		rep["spend"] = spend
	}
	return rep
}

// addCost puts what task id cost into rep, agentbox task result's answer (#1132), and what it cost with all that it started if it is the first
// task of its trace. A task that sent no request to a vendor has no cost. If agentbox-keys doesn't say it, the answer stands without, and noCost
// tells that apart.
func (t *tasks) addCost(rep reply, id string) {
	var trace string
	var parent sql.NullString
	if t.db.QueryRow(`SELECT trace, parent FROM task_registry WHERE task=?`, id).Scan(&trace, &parent) != nil {
		return // no row: a task of the box that this one was imported from
	}
	var costs map[string]keys.Cost
	if err := ledger(map[string]any{"call": "spend.trace", "trace": trace}, budgetWait, &costs); err != nil {
		log.Printf("task %s: agentbox-keys doesn't say what it cost: %v", id, err)
		rep["noCost"] = true
		return
	}
	var all keys.Cost
	for _, c := range costs {
		all.Spent += c.Spent
		all.Held += c.Held
	}
	own, asked := costs[id]
	if more := !parent.Valid && all != own; asked || more {
		rep["cost"] = own
		if more {
			rep["costOfAll"] = all
		}
	}
}
