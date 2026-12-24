// Package onfailure is what a triage task learns of a failed agentbox unit (ARCHITECTURE.md §7, #755): a struct that
// agentbox writes from systemd's own values, never a journal line or an app's log. The health check reads those values
// with systemctl show (ParseShow), keeps the last ones in units.json (State) and sends each new failure or restart to
// rootd as unit.failed (Diff); rootd queues the struct, and agentboxd starts the triage task with Prompt's fixed text
// and the struct's JCS.
package onfailure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

// Path is units.json: the health check's last values of each release unit, root 0600. It changes only once rootd took
// every failure the run found, so a failure rootd never saw is sent again.
const Path = "/var/lib/agentbox/os/units.json"

// AppPrefix starts the unit name of an app's failure, which rootd queues for its owner (ARCHITECTURE.md §4.1): app:<app>.
const AppPrefix = "app:"

// Results are a struct's result words: systemd's Result= of a failed unit, restart for a unit systemd restarted, and
// other for any other result.
var Results = []string{"exit-code", "signal", "timeout", "core-dump", "watchdog", "start-limit-hit", "restart", "oom-kill", "resources",
	"protocol", "other"}

// maxTime bounds a timestamp, in microseconds since the epoch: JCS writes integers exactly up to 2^53.
const maxTime = 1<<53 - 1

// Struct is one failure or restart of a unit, all of it agentbox's or systemd's own values.
type Struct struct {
	Unit       string     `json:"unit"`
	Result     string     `json:"result"`
	ExitCode   int64      `json:"exit_code"` // the main process's exit status, when it exited
	Signal     int64      `json:"signal"`    // the signal that killed it, when one did
	Timestamps Timestamps `json:"timestamps"`
}

// Timestamps are the unit's last moves, in microseconds since the epoch (0: never), and its automatic restarts.
type Timestamps struct {
	ActiveEnter   int64 `json:"activeEnter"`
	InactiveEnter int64 `json:"inactiveEnter"`
	Restarts      int64 `json:"restarts"`
}

// Check refuses a struct no failure gives: a unit name that is no release unit's grammar or app:<app>, a result outside
// Results, an exit status past 255, a signal past 64, both of them set, or a timestamp or count out of range.
func (s Struct) Check() error {
	if !ops.KindUnit.Valid(s.Unit) && !(strings.HasPrefix(s.Unit, AppPrefix) && ops.KindApp.Valid(s.Unit[len(AppPrefix):])) {
		return errors.New("onfailure: unit is neither a unit name nor app:<app>")
	}
	if !slices.Contains(Results, s.Result) {
		return errors.New("onfailure: unknown result")
	}
	switch t := s.Timestamps; {
	case s.ExitCode < 0 || s.ExitCode > 255:
		return errors.New("onfailure: exit_code is out of 0-255")
	case s.Signal < 0 || s.Signal > 64:
		return errors.New("onfailure: signal is out of 0-64")
	case s.ExitCode != 0 && s.Signal != 0:
		return errors.New("onfailure: a process that exited was not killed by a signal")
	case t.ActiveEnter < 0 || t.ActiveEnter > maxTime || t.InactiveEnter < 0 || t.InactiveEnter > maxTime:
		return errors.New("onfailure: a timestamp is out of range")
	case t.Restarts < 0 || t.Restarts > 1<<32-1:
		return errors.New("onfailure: restarts is out of range")
	}
	return nil
}

// ParseStruct reads one struct, as unit.failed carries it: one JSON object, in a form JCS takes (no repeated member,
// no data after it), with exactly the struct's members, then Check. Its errors hold no byte of b.
func ParseStruct(b []byte) (Struct, error) {
	c, err := jcs.Canonical(b)
	if err != nil {
		return Struct{}, errors.New("onfailure: not one JSON value")
	}
	var s Struct
	if json.Unmarshal(b, &s) != nil {
		return Struct{}, errors.New("onfailure: not a struct object with every member")
	}
	j, err := s.JCS()
	if err != nil {
		return Struct{}, err
	}
	// exactly the members, each named as the struct names it: a missing one reads as 0, and encoding/json would take
	// "Unit" for unit
	if !bytes.Equal(c, j) {
		return Struct{}, errors.New("onfailure: not a struct object with every member")
	}
	return s, nil
}

// JCS is the struct's RFC 8785 bytes: what rootd queues and the only variable part of a triage prompt.
func (s Struct) JCS() ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return jcs.Canonical(b)
}

// promptText is a triage task's prompt but for the struct: fixed, so nothing a unit or an app writes reaches it.
const promptText = `An agentbox unit failed or restarted, and you are its triage task. Work out the likely cause from the record below and what you can read, then report what you found and what a human should do next.

The record is agentbox's own, made from systemd's state of the unit: its name (app:<name> for one of your apps), systemd's result (restart when systemd restarted the unit), the exit status, the signal, when the unit last became active and inactive, in microseconds since the Unix epoch, and how many times systemd restarted it. It holds no log text. This task started tainted, so every operation but reads and safe ones waits for a human's signature.

`

// Prompt is the triage prompt for a struct's JCS: the fixed text, then the struct.
func Prompt(structJCS []byte) string { return promptText + string(structJCS) }

// Unit is one unit's values from systemctl show (Props): the ones a struct and units.json need, and those by which the
// health check tells whether the unit is as it should be (#741).
type Unit struct {
	ID, ActiveState, Result      string
	ExecMainCode, ExecMainStatus int64
	NRestarts                    int64
	ActiveEnter, InactiveEnter   int64  // microseconds since the epoch, 0 when unset
	LoadState                    string // loaded, masked, not-found and so on
	UnitFileState                string // enabled, static and so on; "" for a unit with no file
	Skipped                      bool   // systemd last checked the unit's conditions, and one was not met
}

// Props are the properties the health check asks systemctl show for, with --timestamp=us+utc.
const Props = "Id,ActiveState,Result,ExecMainCode,ExecMainStatus,NRestarts,ActiveEnterTimestamp,InactiveEnterTimestamp," +
	"LoadState,UnitFileState,ConditionResult,ConditionTimestamp"

// tsLayout is systemctl's --timestamp=us+utc form, which its show prints the timestamp properties in.
const tsLayout = "Mon 2006-01-02 15:04:05.000000 UTC"

// word is a state or result word: systemd's are lowercase letters and hyphens.
func word(s string) (string, error) {
	if s == "" || len(s) > 32 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz-") != "" {
		return "", errors.New("not a state word")
	}
	return s, nil
}

// ParseShow reads systemctl show's output for several units: blocks of Key=Value lines, one block per unit, apart by
// a blank line. A block needs a valid Id, its ActiveState and its Result; a line with no '=', a property twice, a word
// or number of another form and a timestamp not in tsLayout are refused. A unit shown twice (an alias and its unit) is
// kept once, as its first block has it. A property systemd has not got for the unit type (a socket's NRestarts) is 0,
// as is an empty timestamp, and properties Props doesn't name are skipped. ConditionResult is no also before systemd's
// first check of the conditions, which has no ConditionTimestamp: that unit was not skipped.
func ParseShow(b []byte) ([]Unit, error) {
	var out []Unit
	for i, block := range strings.Split(string(b), "\n\n") {
		if strings.TrimSpace(block) == "" {
			continue
		}
		var u Unit
		var unmet bool
		var checked int64
		seen := map[string]bool{}
		for _, l := range strings.Split(strings.Trim(block, "\n"), "\n") {
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				return nil, fmt.Errorf("onfailure: block %d: a line with no '='", i+1)
			}
			if seen[k] {
				return nil, fmt.Errorf("onfailure: block %d: %s twice", i+1, k)
			}
			seen[k] = true
			var err error
			switch k {
			case "Id":
				u.ID = v
			case "ActiveState":
				u.ActiveState, err = word(v)
			case "Result":
				u.Result, err = word(v)
			case "LoadState":
				u.LoadState, err = word(v)
			case "UnitFileState":
				if v != "" {
					u.UnitFileState, err = word(v)
				}
			case "ConditionResult":
				if unmet = v == "no"; !unmet && v != "yes" {
					err = errors.New("neither yes nor no")
				}
			case "ConditionTimestamp":
				checked, err = stamp(v)
			case "ExecMainCode":
				u.ExecMainCode, err = count(v, 3)
			case "ExecMainStatus":
				u.ExecMainStatus, err = count(v, 255)
			case "NRestarts":
				u.NRestarts, err = count(v, 1<<32-1)
			case "ActiveEnterTimestamp":
				u.ActiveEnter, err = stamp(v)
			case "InactiveEnterTimestamp":
				u.InactiveEnter, err = stamp(v)
			}
			if err != nil {
				return nil, fmt.Errorf("onfailure: block %d: %s: %v", i+1, k, err)
			}
		}
		if !ops.KindUnit.Valid(u.ID) || u.ActiveState == "" || u.Result == "" {
			return nil, fmt.Errorf("onfailure: block %d: no unit name, state or result", i+1)
		}
		u.Skipped = unmet && checked != 0
		if slices.ContainsFunc(out, func(o Unit) bool { return o.ID == u.ID }) {
			continue // an alias of a unit read already: systemctl shows the unit again, under its own Id
		}
		out = append(out, u)
	}
	return out, nil
}

// count is a decimal of at most max, with no sign or leading zero.
func count(v string, max int64) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > max || strconv.FormatInt(n, 10) != v {
		return 0, fmt.Errorf("not a count of at most %d", max)
	}
	return n, nil
}

// stamp is a timestamp in tsLayout as microseconds since the epoch, or 0 for an empty one.
func stamp(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	t, err := time.Parse(tsLayout, v)
	if err != nil || t.Format(tsLayout) != v {
		return 0, errors.New("not a timestamp in systemctl's us+utc form")
	}
	if us := t.UnixMicro(); us > 0 && us <= maxTime {
		return us, nil
	}
	return 0, errors.New("a timestamp out of range")
}

// Seen is what units.json keeps of a unit: its restart count, and when it last failed, by its InactiveEnter (0 while
// it is not failed).
type Seen struct {
	Restarts int64 `json:"restarts"`
	FailedAt int64 `json:"failedAt"`
}

// State is units.json: the boot it was written in, since systemd's counts start again at each boot, and each unit's
// Seen.
type State struct {
	Boot  string          `json:"boot"`
	Units map[string]Seen `json:"units"`
}

// ReadState reads units.json at p. A missing or unreadable file is no state, for boot: every failure the units hold
// is new, and rootd takes one it took already as a duplicate.
func ReadState(p, boot string) State {
	var s State
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &s) != nil || s.Boot != boot || s.Units == nil {
		return State{Boot: boot, Units: map[string]Seen{}}
	}
	return s
}

// Record is the state that cur leaves for the next run.
func Record(boot string, cur []Unit) State {
	s := State{Boot: boot, Units: map[string]Seen{}}
	for _, u := range cur {
		x := Seen{Restarts: u.NRestarts}
		if u.ActiveState == "failed" {
			x.FailedAt = u.InactiveEnter
		}
		s.Units[u.ID] = x
	}
	return s
}

// Diff is the failures and restarts in cur since last, one struct per unit at most: a unit failed at another time than
// last saw, with systemd's result, else one systemd restarted more often than last saw, as restart. A count that went
// down (a manual start or reset-failed) is no event.
func Diff(last State, cur []Unit) []Struct {
	var out []Struct
	for _, u := range cur {
		l := last.Units[u.ID]
		var result string
		switch {
		case u.ActiveState == "failed" && u.InactiveEnter != l.FailedAt:
			result = "other"
			if slices.Contains(Results, u.Result) && u.Result != "restart" {
				result = u.Result
			}
		case u.NRestarts > l.Restarts:
			result = "restart"
		default:
			continue
		}
		out = append(out, StructOf(u, result))
	}
	return out
}

// StructOf is u's struct with result: its exit status when its main process exited, the signal when one killed it.
func StructOf(u Unit, result string) Struct {
	s := Struct{Unit: u.ID, Result: result, Timestamps: Timestamps{ActiveEnter: u.ActiveEnter, InactiveEnter: u.InactiveEnter, Restarts: u.NRestarts}}
	switch u.ExecMainCode {
	case 1: // CLD_EXITED: the status is the exit status
		s.ExitCode = u.ExecMainStatus
	case 2, 3: // CLD_KILLED, CLD_DUMPED: the status is the signal
		if u.ExecMainStatus <= 64 {
			s.Signal = u.ExecMainStatus
		}
	}
	return s
}

// ReleaseUnits are the unit files in a release's systemd dir that a struct may name, sorted: each of a type the unit
// grammar takes, but templates.
func ReleaseUnits(dir string) ([]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var u []string
	for _, e := range es {
		if n := e.Name(); e.Type().IsRegular() && !strings.Contains(n, "@") && ops.KindUnit.Valid(n) {
			u = append(u, n)
		}
	}
	return u, nil
}
