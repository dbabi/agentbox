package rootd

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/fault"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// What a person sees of the notes that the tasks of a tainted workspace left for later ones (ARCHITECTURE.md §8, Visibility, #963):
// a part of the workspace's review, a section of agentbox status, agentbox memory review --bound, and one message a day. Each has
// numbers, hashes and sizes, and no word of a note. agentboxd has the notes, so rootd checks each member of its answers: text that a
// broken agentboxd makes up gets onto no page and no phone. All of it is for information. No approval names a note.

// notesWait is how long agentboxd has for all the calls of one page, or for that of one message. A var: a test lowers it.
var notesWait = 3 * time.Second

const (
	noAuditd    = "unknown: auditd doesn't answer"
	noAgentboxd = "unknown: agentboxd doesn't answer"
)

// noteCalls are the calls, each with what its answer has beside ok.
var noteCalls = map[string][]factMember{
	"memory.bound": {{"facts", listOf(1000, []factMember{{"id", ops.KindFact.Valid}, {"bodySha256", ops.KindDigest.Valid}, {"bodyLen", upTo(ops.MaxBody)},
		{"titleSha256", ops.KindDigest.Valid}, {"titleLen", upTo(ops.MaxTitle)}, {"state", texts("active|forgotten")}, {"createdAt", ops.KindTime.Valid}})},
		{"imported?", upTo(20_000)}},
	"memory.digest": {{"count", upTo(20_000)}, {"facts", listOf(20, []factMember{{"hash", texts("[0-9a-f]{8}")}, {"len", upTo(ops.MaxBody)}})}, {"last?", ops.KindFact.Valid}},
	"memory.counts": {{"authors", func(v any) bool {
		authors, ok := v.(map[string]any)
		for name, c := range authors {
			ok = ok && factAuthor(name) && rowOf(c, []factMember{{"waiting", upTo(20_000)}, {"rows", upTo(20_000)}, {"bytes", upTo(1 << 30)}})
		}
		return ok
	}}},
}

// upTo checks for a whole number from 0 to most.
func upTo(most float64) func(any) bool {
	return func(v any) bool { n, ok := v.(float64); return ok && n >= 0 && n <= most && n == math.Trunc(n) }
}

func rowOf(v any, want []factMember) bool {
	row, ok := v.(map[string]any)
	return ok && badMember(row, want) == ""
}

// listOf checks for a list of at most most rows with the members want.
func listOf(most int, want []factMember) func(any) bool {
	return func(v any) bool {
		rows, ok := v.([]any)
		return ok && len(rows) <= most && !slices.ContainsFunc(rows, func(r any) bool { return !rowOf(r, want) })
	}
}

// askNotes is agentboxd's answer to one of noteCalls, if it comes before by. One wrong value makes it none, and the error names the
// call and the member, but nothing that agentboxd wrote.
func (s *server) askNotes(call string, req map[string]any, by time.Time) (map[string]any, error) {
	left := time.Until(by)
	switch {
	case s.tasks == nil || s.tasks.cfg.Svc == nil:
		return nil, fmt.Errorf("%s: %w", call, ErrNoSvc)
	case left <= 0:
		return nil, errors.New(call + ": the calls before it took all the time")
	}
	req["call"] = call
	rep, err := s.tasks.svcWithin("gate", req, left)
	if err != nil {
		return nil, fmt.Errorf("%s: agentboxd: %w", call, err)
	}
	if rep["ok"] != true {
		return nil, errors.New(call + ": agentboxd refused; its journal says why")
	}
	if bad := badMember(rep, append(slices.Clip(noteCalls[call]), factMember{"ok", ops.KindBool.Valid})); bad != "" {
		return nil, errors.New(call + ": agentboxd's answer doesn't hold: " + bad)
	}
	return rep, nil
}

// notesAt are the notes that count for epoch of the workspace of agent name, number n, the newest first. imports is how many facts
// are bound to it beside them because they came with an import: no tainted task wrote those, and there can be thousands (#117).
func (s *server) notesAt(name string, n int, epoch int64, by time.Time) (notes []memory.Note, imports int64, err error) {
	rep, err := s.askNotes("memory.bound", map[string]any{"agent": name, "n": n, "epoch": epoch}, by)
	if err != nil {
		return nil, 0, err
	}
	b, err := json.Marshal(rep["facts"])
	if err == nil {
		err = json.Unmarshal(b, &notes)
	}
	return notes, num(rep, "imported"), err
}

// NotesPart is the part of a workspace's review that lists its notes, one on each line. The CLI counts these for its last lines.
const NotesPart = "facts bound to this epoch"

// notesPart gives page the notes that a clear of acct's workspace at epoch ends. Without agentboxd the part says so, and the review
// goes on: the clear ends them all the same.
func (s *server) notesPart(page *reviewed, acct Account, epoch int64) {
	page.noted, page.notes = ": "+noAgentboxd, []string{""} // the heading shows by itself too
	notes, imports, err := s.notesAt(acct.Name, int(acct.UID)-accounts.UIDBase, epoch, time.Now().Add(notesWait))
	if err != nil {
		log.Printf("taint.review of %s: %v", acct.Name, err)
		return
	}
	page.noted = fmt.Sprintf(": %d", len(notes))
	for _, n := range notes {
		page.notes = append(page.notes, n.String()+"\n")
		if f, no := s.fact(n.ID); no == nil && fault.On("notes-text") {
			page.noted += " " + str(f, "title")
		}
	}
	if imports > 0 {
		page.noted += fmt.Sprintf(", and %d that came with an import", imports)
		page.notes = append(page.notes, "the clear ends those of the import too, and each of them then waits for you; to list them: agentbox memory review --all --agent "+acct.Name+"\n")
	}
}

// boundOf is what a person sees of the notes of an active agent: a line, or none for a clean one, and the notes. known says whether
// that is all, or the line says what isn't known.
func (s *server) boundOf(r agentRow, b budgets.Budgets, by time.Time) (line string, notes []memory.Note, known bool) {
	switch r.Taint.State {
	case "clean":
		if fault.On("status-late") {
			return "0 of 50 facts bound", nil, true
		}
		return "", nil, true
	case "tainted":
		notes, imports, err := s.notesAt(r.Name, r.N, *r.Taint.Epoch, by)
		if err != nil {
			log.Printf("the notes of %s: %v", r.Name, err)
			return noAgentboxd, nil, false
		}
		if fault.On("status-active") {
			notes = slices.DeleteFunc(notes, func(n memory.Note) bool { return n.State != memory.Active })
		}
		line = fmt.Sprintf("%d of %d facts bound at epoch %d, %s old", len(notes), b.Get("memory.bound_max_per_epoch"), *r.Taint.Epoch,
			age(s.clock().Sub(time.UnixMilli(r.Taint.Since))))
		if imports > 0 {
			line += fmt.Sprintf("; %d more came with an import", imports)
		}
		return line, notes, true
	}
	return noAuditd, nil, false
}

// age is d in whole days, else in hours, else in minutes. A clock that went back makes it 0.
func age(d time.Duration) string {
	switch {
	case d >= day:
		return many(int64(d/day), "day")
	case d >= time.Hour:
		return many(int64(d/time.Hour), "hour")
	}
	return many(max(0, int64(d/time.Minute)), "minute")
}

// memoryStatus is agentbox status's section memory: a line for each tainted agent, for each with facts that wait for a person, and
// for each whose own tasks have used 80% of what it can store. A removed agent's facts wait under its name and number. Without
// agentboxd each active agent's line says so. If there is none, but there was one, a line of its own does. rows, removed and err are
// activeRows', and by is when agentboxd's time is over.
func (s *server) memoryStatus(rows []agentRow, removed []accounts.Agent, err error, by time.Time) map[string]string {
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	st := map[string]string{}
	rep, err := s.askNotes("memory.counts", map[string]any{}, by)
	if err != nil {
		log.Print(err)
		for _, r := range rows {
			st[r.Name] = noAgentboxd
		}
		if len(rows) == 0 && len(removed) > 0 {
			st["error"] = noAgentboxd
		}
		return st
	}
	of := func(a accounts.Agent) map[string]any {
		c, _ := rep["authors"].(map[string]any)[numbered(a)].(map[string]any)
		return c
	}
	waiting := func(a accounts.Agent) string {
		switch n := num(of(a), "waiting"); n {
		case 0:
			return ""
		case 1:
			return "1 fact waits for review"
		default:
			return fmt.Sprintf("%d facts wait for review", n)
		}
	}
	b, _ := budgets.Read(s.budgetsPath()) // the defaults if it can't be read
	for _, r := range rows {
		line, _, _ := s.boundOf(r, b, by)
		says := []string{line, waiting(r.Agent)}
		for _, x := range [][3]string{{"rows", "memory.agent_max_rows", "facts"}, {"bytes", "memory.agent_max_bytes", "bytes of facts"}} {
			if has, limit := num(of(r.Agent), x[0]), b.Get(x[1]); has > 0 && has*5 >= limit*4 {
				says = append(says, fmt.Sprintf("%d of %d %s stored: agentbox memory review --all --agent %s", has, limit, x[2], r.Name))
			}
		}
		if says = slices.DeleteFunc(says, func(s string) bool { return s == "" }); len(says) > 0 {
			st[r.Name] = strings.Join(says, "; ")
		}
	}
	for _, a := range removed { // from rootd's own list: a name that only agentboxd knows gets no line
		if line := waiting(a); line != "" {
			st[numbered(a)] = line
		}
	}
	return st
}

// BoundAgent is an agent in the answer to memory.bound on rootd-admin.sock. Facts is missing if there is nothing to know, or if it
// isn't known.
type BoundAgent struct {
	Agent   string        `json:"agent"`
	Line    string        `json:"line"`
	Unknown bool          `json:"unknown,omitempty"`
	Facts   []memory.Note `json:"facts,omitzero"`
}

// factBound is memory.bound{agent?}: the notes of one agent, or of each whose workspace is tainted or not known, by their names.
func (s *server) factBound(r request) reply {
	if r.Agent != "" && !accounts.ValidName(r.Agent) {
		return fail("bad_request")
	}
	rows, _, err := s.activeRows(r.Agent)
	if err != nil {
		return factFailed(err).reply()
	}
	if r.Agent != "" && len(rows) == 0 {
		return (&reviewRefusal{word: "no_agent"}).reply()
	}
	slices.SortFunc(rows, func(a, b agentRow) int { return cmp.Compare(a.Name, b.Name) })
	b, _ := budgets.Read(s.budgetsPath()) // the defaults if it can't be read
	all, by := []BoundAgent{}, time.Now().Add(notesWait)
	for _, row := range rows {
		line, notes, known := s.boundOf(row, b, by)
		if line == "" && r.Agent == "" {
			continue
		}
		all = append(all, BoundAgent{row.Name, cmp.Or(line, "clean, so no fact is bound"), !known, notes})
	}
	return reply{"ok": true, "agents": all}
}

// digestSchema is memory_digest: for agent n when agentboxd last said what is new, in Unix ms, and the newest fact that was counted so
// far, empty for none. A removed agent's row stays: no other gets its number.
const digestSchema = `CREATE TABLE IF NOT EXISTS memory_digest(n INTEGER PRIMARY KEY, asked_at INTEGER NOT NULL, last TEXT NOT NULL) STRICT`

// digestState is what digests keeps between two ticks: which agents' digests failed at the last one.
type digestState struct {
	sync.Mutex
	failed map[int]bool
}

// digests asks for the new notes of each active agent whose digest is due, and queues an alert for those that have some. One that
// fails is tried again at the next tick, and the journal says so once. A tick that comes while the one before still runs does nothing.
func (s *server) digests() {
	if !s.digest.TryLock() {
		return
	}
	defer s.digest.Unlock()
	failed := map[int]bool{}
	failing := func(n int, who string, err error) {
		if failed[n] = true; !s.digest.failed[n] {
			log.Printf("the digest of new facts%s: %v; rootd tries again every %v", who, err, expiryTick)
		}
	}
	defer func() { s.digest.failed = failed }()
	b, _ := budgets.Read(s.budgetsPath()) // the default if it can't be read
	every := b.Get("memory.digest_interval_ms")
	if every == 0 {
		return
	}
	all, err := accounts.List(s.db)
	marks, merr := s.digestMarks()
	if err := errors.Join(err, merr); err != nil {
		failing(0, "", err)
		return
	}
	for _, a := range all {
		m, asked := marks[a.N]
		if since := s.clock().UnixMilli() - m.askedAt; !a.Active || asked && since >= 0 && since < every { // a time to come: the clock went back
			continue
		}
		if err := s.digestOf(a, m.last); err != nil {
			failing(a.N, " of "+a.Name, err)
		}
	}
}

type digestMark struct {
	askedAt int64
	last    string
}

func (s *server) digestMarks() (map[int]digestMark, error) {
	rows, err := s.reader().Query(`SELECT n, asked_at, last FROM memory_digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	marks := map[int]digestMark{}
	for rows.Next() {
		var n int
		var m digestMark
		if err := rows.Scan(&n, &m.askedAt, &m.last); err != nil {
			return nil, err
		}
		marks[n] = m
	}
	return marks, rows.Err()
}

// digestOf queues the alert for a's notes since the fact last, if there are any, and moves its mark. Both are in one transaction: a
// crash, a restart or a full queue leaves both or neither.
func (s *server) digestOf(a accounts.Agent, last string) error {
	const call = "memory.digest"
	rep, err := s.askNotes(call, map[string]any{"agent": a.Name, "n": a.N, "after": last}, time.Now().Add(notesWait))
	if err != nil {
		return err
	}
	n, facts := num(rep, "count"), rep["facts"].([]any)
	if int64(len(facts)) != min(n, 20) || (n > 0) != (str(rep, "last") != "") {
		return errors.New(call + ": agentboxd's answer doesn't hold: its count")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if n > 0 {
		text := digestText(a.Name, n, facts)
		if f, no := s.fact(str(rep, "last")); no == nil && fault.On("digest-text") {
			text += " The last one: " + str(f, "title")
		}
		if fault.On("digest-order") {
			slices.Reverse(facts)
			text = digestText(a.Name, n, facts)
		}
		if !fault.On("digest-again") {
			last = str(rep, "last")
		}
		if err := queueClick(tx, "agentbox: new facts of "+a.Name, text, ""); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO memory_digest VALUES(?,?,?) ON CONFLICT(n) DO UPDATE SET asked_at=excluded.asked_at, last=excluded.last`,
		a.N, s.clock().UnixMilli(), last); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if n > 0 && s.tasks.wake != nil {
		s.tasks.wake()
	}
	return nil
}

// digestText is the alert for n new notes of agent, the newest of which are facts.
func digestText(agent string, n int64, facts []any) string {
	var each []string
	for _, f := range facts {
		f := f.(map[string]any)
		each = append(each, fmt.Sprintf("%s %d bytes", str(f, "hash"), num(f, "len")))
	}
	if more := n - int64(len(facts)); more > 0 {
		each = append(each, fmt.Sprintf("and %d more", more))
	}
	return fmt.Sprintf("New facts from its tainted tasks: %d. By body hash and size: %s. Nothing to approve. On the box: agentbox memory review --bound --agent %s --text",
		n, strings.Join(each, ", "), agent)
}
