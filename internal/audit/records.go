package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// alertKeys are the ALERT reasons since milestone 7 (#736), each rootd's only and with exactly these keys beside type and
// reason; each issue that raises one fills them. An earlier reason keeps the producers bestEffort gives ALERT.
// os_update_held's own reason is why: the record's reason key names the alert.
var alertKeys = map[string][]string{
	"unit_failed":        {"unit", "result", "exit_code", "signal"},      // #755
	"os_update_held":     {"held", "closureHash", "why"},                 // #744
	"os_root_apply":      {"op"},                                         // #740
	"kernel_stale":       {"days"},                                       // #116
	"lists_stale":        {"days"},                                       // #116
	"kernel_floor":       {"entry", "why"},                               // #116
	"model_missing":      nil,                                            // #287
	"decide_off":         nil,                                            // #31
	"decide_slow":        nil,                                            // #983
	"slow_disk":          {"ms"},                                         // #878
	"cas_full":           nil,                                            // #738
	"grubenv_reset":      nil,                                            // #742
	"bootchain_retired":  {"gen"},                                        // #742
	"bootchain_refused":  nil,                                            // #742
	"bootchain_failed":   nil,                                            // #742
	"bootchain_deferred": nil,                                            // #742
	"app_failed":         {"app"},                                        // #27
	"shared_stores_full": nil,                                            // #27
	"task_image_failed":  {"release"},                                    // #757
	"cli_below_floor":    {"task", "cli", "version", "floor", "release"}, // #122
	"disk_readonly":      nil,                                            // #936
	"update_kept":        {"release"},                                    // #1167
	"update_failed":      {"release"},                                    // #1167
}

// connectKeys are a CONNECT record's: an app's tunnel the proxy opened (#750), which taints nothing, since an app is
// no taint subject; class is always untrusted.
var connectKeys = []string{"app", "owner", "host", "port", "class"}

// checkRecord is the schema of the record types milestones 7 (#736) and 8 (#949) add or widen, for producer p: an ALERT
// of a reason in alertKeys from rootd only with exactly its keys, and a CONNECT, a PAD_OVERRUN and a BUS_STRIP with
// exactly theirs: a PAD_OVERRUN is a padded reply that left ms late, with its code or ok (§5.6), and a BUS_STRIP the
// number of agentbox's own metadata keys that agentboxd took out of a text task sent with op (§7). An IMPORT (#117) is
// an Import. The detail names a key, never a value. A non-empty code refuses the record.
func checkRecord(p, typ string, raw map[string]json.RawMessage) (code, detail string) {
	keys := slices.Sorted(maps.Keys(raw)) // type is gone already
	switch typ {
	case "ALERT":
		var reason string
		json.Unmarshal(raw["reason"], &reason)
		want, ok := alertKeys[reason]
		if !ok {
			return "", ""
		}
		if p != rootdProducer {
			return CodeNotAllowed, "ALERT " + reason + " comes only from rootd"
		}
		if !slices.Equal(keys, slices.Sorted(slices.Values(append([]string{"reason"}, want...)))) {
			return CodeBadRecord, "ALERT " + reason + " has exactly the keys " + fmt.Sprint(want)
		}
	case "CONNECT":
		var r struct {
			App   int64  `json:"app"`
			Owner string `json:"owner"`
			Host  string `json:"host"`
			Port  int64  `json:"port"`
			Class string `json:"class"`
		}
		if !slices.Equal(keys, slices.Sorted(slices.Values(connectKeys))) || json.Unmarshal(mapJSON(raw), &r) != nil ||
			r.App < 1 || r.App > ops.MaxApp || !ops.ValidOwner(r.Owner) || !ops.ValidHost(r.Host) || r.Port < 1 || r.Port > 65535 ||
			r.Class != "untrusted" {
			return CodeBadRecord, "CONNECT is {app, owner, host, port, class: untrusted}, each in its grammar"
		}
	case "PAD_OVERRUN":
		var r struct {
			Op   string `json:"op"`
			Code string `json:"code"`
			Ms   *int64 `json:"ms"` // nil for null, which is no number: 0 is one
		}
		exact := slices.Equal(keys, []string{"code", "ms", "op"}) && json.Unmarshal(mapJSON(raw), &r) == nil
		_, op := ops.Lookup(r.Op)
		_, code := ops.LookupCode(r.Code)
		if !exact || !op || !code && r.Code != "ok" || r.Ms == nil || *r.Ms < 0 {
			return CodeBadRecord, "PAD_OVERRUN is {op, code, ms}, each in its grammar"
		}
	case "BUS_STRIP":
		var r struct {
			Task  string `json:"task"`
			Op    string `json:"op"`
			Count int64  `json:"count"`
		}
		exact := slices.Equal(keys, []string{"count", "op", "task"}) && json.Unmarshal(mapJSON(raw), &r) == nil
		if _, op := ops.Lookup(r.Op); !exact || !op || !ids.Is(ids.Task, r.Task) || r.Count < 1 {
			return CodeBadRecord, "BUS_STRIP is {task, op, count}, each in its grammar"
		}
	case TypeImport:
		if _, err := ParseImport(mapJSON(raw)); err != nil {
			return CodeBadRecord, err.Error()
		}
	}
	return "", ""
}

func mapJSON(raw map[string]json.RawMessage) []byte {
	b, _ := json.Marshal(raw)
	return b
}

// llmContradicts reports why keys' local LLM record says requestTainted: false for a task or session the ledger has
// tainted (#287, #736), or "": keys would then serve a tainted task's request as a clean one's, so auditd NACKs the
// record, and keys forwards nothing. A record with no requestTainted (a vendor request) or true is not checked; a
// clean one must name a task or session id.
func llmContradicts(tx *sql.Tx, task string, requestTainted *bool) (string, error) {
	if requestTainted == nil || *requestTainted {
		return "", nil // true turns the instance dirty: it is never a clean caller's then
	}
	holder := "task:" + task
	if ids.Is(ids.Session, task) {
		holder = "session:" + task
	} else if !ids.Is(ids.Task, task) {
		return "LLM requestTainted false needs a task or session id", nil
	}
	v, err := view(tx, holder)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(v.Subjects, func(r taintRow) bool { return r.Tainted }) {
		return "LLM requestTainted false for a task the ledger has tainted", nil
	}
	return "", nil
}
