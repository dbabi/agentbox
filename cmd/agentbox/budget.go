package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/keys"
)

// cmdBudget is what an admin sees and does of the box's limits: show has what the agents spent, and the limits (#1132). set is budget.set's CLI:
// single limits by name, the whole budgets.toml from --file or standard input, or with --task one live task's ask budget (--asks, from what it
// used and granted up to 10).
func cmdBudget(args []string) error {
	if len(args) == 0 || args[0] != "show" && args[0] != "set" {
		return usageError("budget: expected show or set")
	}
	if args[0] == "show" {
		return budgetShow(args[1:])
	}
	fs := flag.NewFlagSet("budget set", flag.ContinueOnError)
	file := fs.String("file", "", "the new budgets.toml, in place of all limits (default: standard input)")
	task := fs.String("task", "", "set this live task's ask budget instead (with --asks)")
	asks := fs.Int("asks", -1, "the task's new ask budget, from what it used and granted up to 10")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if fs.NArg() > 0 {
		if *file != "" || *task != "" || *asks != -1 {
			return usageError("budget set: NAME=N goes without --file, --task and --asks")
		}
		return setLimits(os.Stdout, fs.Args())
	}
	if *task != "" || *asks != -1 {
		if *task == "" || *asks < 0 || *file != "" {
			return errors.New("budget set: --task needs --asks, and no --file")
		}
		return adminCall(map[string]any{"op": "budget.set", "task": *task, "asks": *asks}, "budget set")
	}
	var b []byte
	var err error
	if *file == "" {
		if isTerminal(os.Stdin) { // a person who waits for an answer, not for a file to type
			return usageError("budget set: expected NAME=N, such as keys.day_cap_cents=1000, or a budgets.toml with --file or on standard input. " +
				"agentbox budget show --all lists the limits")
		}
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	} else {
		b, err = os.ReadFile(*file)
	}
	if err != nil {
		return err
	}
	return adminCall(map[string]any{"op": "budget.set", "budgets": string(b)}, "budget set")
}

// setLimits is agentbox budget set NAME=N ...: each limit to its new value, or with NAME=default back to its default. The others stay.
func setLimits(w io.Writer, args []string) error {
	limits := map[string]*int64{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		n, err := strconv.ParseInt(v, 10, 64)
		_, twice := limits[k]
		switch {
		case !ok || k == "":
			return usageError(fmt.Sprintf("budget set: %+q is no NAME=N, such as keys.day_cap_cents=1000", a))
		case twice:
			return usageError(fmt.Sprintf("budget set: %+q is there twice", k))
		case v == "default":
			limits[k] = nil
		case err != nil:
			return usageError(fmt.Sprintf("budget set: %+q takes a whole number, or default", k))
		default:
			limits[k] = &n
		}
	}
	line, err := adminLine(map[string]any{"op": "budget.set", "limits": limits}, "budget set")
	var rep struct{ Was map[string]int64 }
	if err != nil || json.Unmarshal(line, &rep) != nil {
		fmt.Fprint(w, printable(string(line)))
		return err
	}
	dayWas, money := rep.Was[dayCap], false
	dayNow := dayWas
	if v, set := limits[dayCap]; set {
		if dayNow = 0; v != nil {
			dayNow = *v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(limits)) {
		money = money || strings.HasPrefix(k, "keys.")
		was := "the default, " + limitOf(k, budgets.Defaults[k])
		now := was
		if _, ok := budgets.Defaults[k]; !ok {
			was, now = noShare(dayWas), noShare(dayNow)
		}
		if v := limits[k]; v != nil {
			now = limitOf(k, *v)
		}
		if v, set := rep.Was[k]; set {
			was = limitOf(k, v)
		}
		fmt.Fprintf(w, "%s is now %s. It was %s.\n", printable(k), now, was)
	}
	if money { // the limits are in force: what follows can't make the command fail
		if line, err := adminLineFor(map[string]any{"op": "budget.show", "days": 1}, "budget show", time.Minute); err == nil {
			var now budgetReport
			if json.Unmarshal(line, &now) == nil {
				fmt.Fprint(w, now.tooLittle())
			}
		}
	}
	return nil
}

// noShare is what an agent without a share of its own has: a part of the day's limit, if there is one.
func noShare(day int64) string {
	if day == 0 {
		return "off (no limit)"
	}
	return "an equal part of the rest"
}

// budgetReport is rootd's answer to budget.show.
type budgetReport struct {
	Limits  budgets.Budgets
	Agents  []string
	Spend   *keys.Report
	NoSpend string
}

// tooLittle says where less is left than a request of Claude Code may cost. The box refuses such a request though hardly anything was spent,
// and the sums alone don't show why.
func (r *budgetReport) tooLittle() string {
	need, s := keys.Answer(keys.ClaudeModel), ""
	if t := r.Limits.Get("keys.trace_cents"); t > 0 && keys.Cents(t) < need {
		s = fmt.Sprintf("keys.trace_cents is less than one request of Claude Code may cost, %s and its input. So the box refuses each one.\n", dollars(need))
	}
	if r.Spend == nil {
		return s
	}
	used, who := map[string]int64{}, []string{}
	for _, d := range r.Spend.Days {
		if d.Day == r.Spend.Today {
			used[d.Agent] += d.Spent + d.Held
		}
	}
	for _, a := range r.Agents {
		if may, limited := r.Spend.May[a]; limited && may-used[a] < need {
			who = append(who, printable(a))
		}
	}
	if len(who) > 0 {
		s += fmt.Sprintf("Less is left today than one request of Claude Code may cost, %s and its input. So the box refuses it for: %s\n", dollars(need), strings.Join(who, ", "))
	}
	return s
}

// budgetShow is agentbox budget show (#1132).
func budgetShow(args []string) error {
	fs := flag.NewFlagSet("budget show", flag.ContinueOnError)
	days := fs.Int("days", 1, fmt.Sprintf("how many UTC days, today included, up to %d", keys.MaxDays))
	all := fs.Bool("all", false, "every limit, also those at their default")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *days < 1 || *days > keys.MaxDays {
		return usageError(fmt.Sprintf("budget show: --days goes from 1 to %d", keys.MaxDays))
	}
	line, err := adminLineFor(map[string]any{"op": "budget.show", "days": *days}, "budget show", time.Minute)
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	return printBudget(os.Stdout, line, *days, *all, time.Now())
}

// printBudget prints line, rootd's answer: what was spent, day by day, then the limits.
func printBudget(w io.Writer, line []byte, days int, all bool, now time.Time) error {
	var rep budgetReport
	if err := json.Unmarshal(line, &rep); err != nil {
		return fmt.Errorf("budget show: rootd's answer does not decode: %v", err)
	}
	if rep.Spend != nil {
		for d := range int64(days) {
			printDay(w, *rep.Spend, rep.Spend.Today-d, rep.Agents, rep.Limits.Get(dayCap), now)
		}
		fmt.Fprint(w, "The box counts tokens at the list prices that this release knows. The vendor's bill can differ.\n")
	}
	fmt.Fprint(w, rep.tooLittle())
	if rep.Spend != nil {
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "Limits:")
	names := slices.Collect(maps.Keys(rep.Limits))
	for k := range budgets.Defaults {
		if _, set := rep.Limits[k]; !set && (all || k == dayCap || k == "keys.trace_cents") {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, k := range names {
		what, v := budgets.What[k], rep.Limits.Get(k)
		if a, share := strings.CutPrefix(k, budgets.SharePrefix); share && slices.Contains(rep.Agents, a) {
			what = "this agent's own part of " + dayCap + "; the others share the rest"
		} else if share {
			what = "for an agent that this box doesn't have; NAME=default takes it away"
		} else if def := budgets.Defaults[k]; v != def {
			what += fmt.Sprintf(" (default: %s)", limitOf(k, def))
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", printable(k), limitOf(k, v), what)
	}
	tw.Flush()
	if rep.Limits.Get(dayCap) == 0 {
		n := 10 * max(len(rep.Agents), 1) // $10 for each one: with less than tooLittle's sum, an agent gets no answer at all
		fmt.Fprintf(w, "There is no limit for a day. This sets one of $%d for all agents together: agentbox budget set %s=%d00\n", n, dayCap, n)
	}
	if !all {
		fmt.Fprintln(w, "agentbox budget show --all lists every limit. agentbox budget set NAME=N changes one.")
	}
	if rep.Spend == nil {
		return fmt.Errorf("budget show: agentbox-keys doesn't say what was spent: %s", printable(rep.NoSpend))
	}
	return nil
}

const dayCap = "keys.day_cap_cents"

// printDay prints what each agent spent on the UTC day d, and all of them together. Today each active agent has a line, with its limit if the box
// has one for a day.
func printDay(w io.Writer, r keys.Report, d int64, active []string, capCents int64, now time.Time) {
	costs, sum := map[string]keys.Cost{}, keys.Cost{}
	for _, x := range r.Days {
		if x.Day == d {
			costs[x.Agent] = x.Cost
			sum.Spent += x.Spent
			sum.Held += x.Held
		}
	}
	date, today := time.Unix(d*86400, 0).UTC().Format(time.DateOnly), d == r.Today
	if today {
		left := max(time.Unix((d+1)*86400, 0).Sub(now), 0)
		fmt.Fprintf(w, "Spent today, %s in UTC, which ends in %d h %d min:\n", date, int(left.Hours()), int(left.Minutes())%60)
		for _, a := range active {
			if _, asked := costs[a]; !asked {
				costs[a] = keys.Cost{}
			}
		}
	} else {
		fmt.Fprintf(w, "%s:\n", date)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	row := func(name string, c keys.Cost, of int64, limited bool) {
		s := dollars(c.Spent)
		if limited && today {
			s += " of " + dollars(of)
		}
		fmt.Fprintf(tw, "  %s\t%s\n", printable(name), s+heldText(c.Held))
	}
	for _, a := range slices.Sorted(maps.Keys(costs)) {
		may, limited := r.May[a]
		name := a
		if strings.Contains(a, "#") {
			name += " (removed)"
		}
		row(name, costs[a], may, limited)
	}
	row("all agents", sum, keys.Cents(capCents), capCents > 0)
	tw.Flush()
}

// heldText follows a sum that was spent: what is held beside it, until the requests that still run have ended.
func heldText(n int64) string {
	if n == 0 {
		return ""
	}
	return ", and " + dollars(n) + " held for requests that still run"
}

// dollars is n nanodollars as a price. What is under a cent says so: a small request isn't free.
func dollars(n int64) string {
	const cent = 10_000_000
	if n > 0 && n < cent {
		return "under $0.01"
	}
	c := n / cent
	if n%cent >= cent/2 {
		c++
	}
	return fmt.Sprintf("$%d.%02d", c/100, c%100)
}

// limitOf is the limit k at v, with the unit that a person reads for cents, bytes and milliseconds.
func limitOf(k string, v int64) string {
	s, day := strconv.FormatInt(v, 10), int64(24*time.Hour/time.Millisecond)
	switch {
	case v == 0 && (k == dayCap || k == "keys.trace_cents"): // so that keys.day_cap_cents=$10, which a shell makes 0, doesn't pass for a limit
		return "0 (no limit)"
	case v == 0:
		return s
	case strings.HasPrefix(k, "keys."):
		return fmt.Sprintf("%s ($%d.%02d)", s, v/100, v%100)
	case strings.Contains(k, "bytes") && v >= 1<<30:
		return fmt.Sprintf("%s (%.1f GiB)", s, float64(v)/(1<<30))
	case strings.Contains(k, "bytes") && v >= 1<<20:
		return s + " (" + mib(uint64(v)) + ")"
	case strings.Contains(k, "bytes") && v >= 1<<10:
		return fmt.Sprintf("%s (%.1f KiB)", s, float64(v)/(1<<10))
	case strings.HasSuffix(k, "_ms") && v%day == 0:
		return fmt.Sprintf("%s (%d x 24 h)", s, v/day)
	case strings.HasSuffix(k, "_ms"):
		return fmt.Sprintf("%s (%s)", s, time.Duration(v)*time.Millisecond)
	}
	return s
}
