package resolve

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd/nl"
)

// Schema is the resolver's part of rootd.db (Appendix E). set_elements is the refill source and what fwcheck reads:
// every element any dst set may hold, with the latest expiry; an expired one keeps its row while its answers stay.
// set_answers says which entry each element answers, so a removed entry revokes exactly its elements; an element two
// entries share stays until both are gone. clock is the fw.Clock the expiries are on (see rebase).
const Schema = `
CREATE TABLE IF NOT EXISTS set_elements(set_name TEXT NOT NULL, element TEXT NOT NULL, expires_at INTEGER,
  PRIMARY KEY(set_name, element)) STRICT;
CREATE TABLE IF NOT EXISTS set_answers(entry TEXT NOT NULL, set_name TEXT NOT NULL, element TEXT NOT NULL,
  expires_at INTEGER NOT NULL, PRIMARY KEY(entry, set_name, element)) STRICT;
CREATE TABLE IF NOT EXISTS clock(id INTEGER PRIMARY KEY CHECK (id = 1), boot_id TEXT NOT NULL,
  offset_ms INTEGER NOT NULL) STRICT;
`

// Sets are the destination sets rootd owns.
var Sets = fw.DstSets

// Service is rootd's resolver. Every field but Deny and TaskAgents is required.
type Service struct {
	DB       *sql.DB
	Dir      string // EgressDir
	Resolver interface {
		ResolveHostname(context.Context, string) ([]netip.Addr, error)
	}
	Route func(netip.Addr) string // nl.CheckRoute
	// Own lists the box's addresses on every interface with their prefix lengths (OwnAddrs), read again at each
	// resolution.
	Own func() ([]netip.Prefix, error)
	Nft interface {
		Run(string) error
		List(string) ([]string, error)
	}
	Flows   func(netip.Addr, uint16, uint32) (int, error) // nl.DeleteFlows: the TCP flows to addr:port with a conntrack mark
	Now     func() time.Time
	Clock   func() (string, int64) // fw.Clock
	Timeout time.Duration          // set element timeout: 10 min (Appendix B)
	// Deny receives each refusal; detail (addresses, the failed check) is for audit only.
	Deny func(svc, entry, reason, detail string)
	// TaskAgents maps a live task to the agents of its chain, its own last, for the proxy's per-agent lists (rootd's task
	// registry); none for a task that is not live. nil: the proxy resolves nothing.
	TaskAgents func(task string) []string
	// Pref64 lists the NAT64 prefixes networkd learned (Networkd.Pref64); nil skips that source.
	Pref64 func(context.Context) ([]netip.Prefix, error)
	// TCPFlows lists the destination and mark of every TCP conntrack entry (nl.TCPFlows), for the answers past
	// AnswerRetention.
	TCPFlows func() (map[nl.Flow]bool, error)

	mu sync.Mutex
}

func entryKey(svc string, e Entry) string { return svc + " " + e.String() }

func parseEntryKey(k string) (string, Entry, error) {
	svc, rest, _ := strings.Cut(k, " ")
	e, err := ParseEntry(rest)
	return svc, e, err
}

func (s *Service) deny(svc string, e Entry, reason, detail string) *Refused {
	if s.Deny != nil {
		s.Deny(svc, e.String(), reason, detail)
	}
	return &Refused{reason, detail}
}

// Resolve is one broker request: re-check the allowlist, resolve, refuse the whole name if any answer fails a check,
// record the answers in rootd.db, then add them to <svc>_dst with the element timeout. It returns the addresses in
// resolved's order and their expiry.
func (s *Service) Resolve(ctx context.Context, svc, task string, e Entry) ([]netip.Addr, time.Time, error) {
	if svc != "proxy" {
		return s.resolve(ctx, svc, e, func(l *Lists) string { return unless(l.Allowed(svc, "", e)) })
	}
	var agents []string
	if s.TaskAgents != nil {
		agents = s.TaskAgents(task)
	}
	if len(agents) == 0 {
		return nil, time.Time{}, s.deny(svc, e, NotAllowlisted, "no live task "+task)
	}
	return s.resolve(ctx, svc, e, func(l *Lists) string { return l.RefusedChain(agents, e) })
}

// unless is the refusal of an entry that no list names, or "" when one does.
func unless(allowed bool) string {
	if allowed {
		return ""
	}
	return NotAllowlisted
}

// ResolveApp is Resolve for app m, which the proxy names for a CONNECT on the app's egress socket (#750): m's own list
// must name e. rootd removes that list before the app stops, so an app that is not up resolves nothing.
func (s *Service) ResolveApp(ctx context.Context, m int, e Entry) ([]netip.Addr, time.Time, error) {
	return s.resolve(ctx, "proxy", e, func(l *Lists) string { return unless(l.AllowedApp(m, e)) })
}

// resolve is Resolve once the holder is known: refused says why the lists don't let it reach e, or "".
func (s *Service) resolve(ctx context.Context, svc string, e Entry, refused func(*Lists) string) ([]netip.Addr, time.Time, error) {
	check := func() (string, error) {
		if svc == "ntfy" { // rootd's own entry reads no list: a bad line in one stops no ntfy_dst refresh (#432)
			return unless(e == NtfyEntry), nil
		}
		l, err := LoadLists(s.Dir)
		if err != nil {
			return "", err
		}
		return refused(l), nil
	}
	if why, err := check(); err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	} else if why != "" {
		return nil, time.Time{}, s.deny(svc, e, why, "")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := s.Resolver.ResolveHostname(ctx, e.Host)
	if err != nil {
		r, ok := err.(*Refused)
		if !ok {
			r = &Refused{Unavailable, err.Error()}
		}
		return nil, time.Time{}, s.deny(svc, e, r.Reason, r.Detail)
	}
	nsp, err := NAT64Prefixes(ctx, s.Resolver.ResolveHostname, s.Pref64)
	if err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, "NAT64 prefix discovery: "+err.Error())
	}
	own, err := s.Own()
	if err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, "interface addresses: "+err.Error())
	}
	var use []netip.Addr
	for _, a := range addrs {
		why := CheckPrefix(a, nsp...)
		if why == "" {
			why = s.Route(a)
		}
		if why == "" {
			// an address in DAD has no local route yet, and with no prefix route either (SLAAC under an off-link
			// prefix) the route check passes it and the rest of its network
			why = ownCheck(a, own)
		}
		for _, v4 := range wrapped4(a, nsp) {
			if why != "" {
				break
			}
			// a NAT64 or 6to4 answer goes out the IPv6 default route, but reaches its IPv4 address; with no IPv4
			// default route (an IPv6-only NAT64 box) the route check has nothing to compare
			w := s.Route(v4)
			if w == nl.NoDefaultRoute {
				w = ""
			}
			if w == "" {
				w = ownCheck(v4, own)
			}
			if w != "" {
				why = "wraps " + v4.String() + " " + w
			}
		}
		switch why {
		case "":
			use = append(use, a)
		case nl.NoDefaultRoute:
			// the box has no route for this family (IPv4-only LAN): unusable, not a reason to refuse the name
		default:
			return nil, time.Time{}, s.deny(svc, e, NonPublic, fmt.Sprintf("%s: %s (answers %v)", a, why, addrs))
		}
	}
	if len(use) == 0 {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, fmt.Sprintf("no default route for any answer %v", addrs))
	}
	addrs = use

	s.mu.Lock()
	defer s.mu.Unlock()
	if why, err := check(); err != nil || why != "" { // removed while we resolved: the removal's revocation already ran
		return nil, time.Time{}, s.deny(svc, e, cmp.Or(why, NotAllowlisted), "removed during resolution")
	}
	now := s.Now()
	exp := now.Add(s.Timeout)
	var add []Timed
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	}
	defer tx.Rollback()
	if err := s.rebase(tx, now.UnixMilli()); err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	}
	for _, a := range addrs {
		el := Elem{SetFor(svc, a), a, e.Port}
		if _, err := tx.Exec(`INSERT INTO set_answers VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET expires_at=excluded.expires_at`,
			entryKey(svc, e), el.Set, el.Key(), exp.UnixMilli()); err != nil {
			return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
		}
		add = append(add, Timed{el, s.Timeout})
	}
	// the row before the element (§6.1): fwcheck and refill trust rootd.db, never the kernel
	if err := syncElements(tx); err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	}
	if err := tx.Commit(); err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	}
	if err := s.Nft.Run(AddScript(add, s.Timeout)); err != nil {
		return nil, time.Time{}, s.deny(svc, e, Unavailable, err.Error())
	}
	return addrs, exp, nil
}

// rebase moves every dst expiry by the wall step since the clock row (same boot), so the rows stay in step with the
// kernel's element timeouts, which a wall step does not move; then it records the current clock. Without it a forward
// step makes fwcheck read live elements as alterations, and a backward one makes refill add expiries past the timeout.
// It writes the clock row only when it moved (#219 R154). A step across boots it can't see, such as a boot with the
// clock behind: Resolve never writes an expiry past now+Timeout, so a later one is capped there (#219 R152).
func (s *Service) rebase(tx *sql.Tx, now int64) error {
	boot, off := s.Clock()
	var b string
	var o int64
	err := tx.QueryRow(`SELECT boot_id, offset_ms FROM clock`).Scan(&b, &o)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	same := err == nil && b == boot
	if d := off - o; !same || d < -1 || d > 1 { // 1 ms is fw.Clock's own rounding, not a step
		if same {
			in, args := inSets()
			if _, err := tx.Exec(`UPDATE set_answers SET expires_at = expires_at + ?`, d); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE set_elements SET expires_at = expires_at + ? WHERE set_name IN `+in, append([]any{d}, args...)...); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO clock VALUES(1, ?, ?) ON CONFLICT DO UPDATE SET boot_id = excluded.boot_id,
			offset_ms = excluded.offset_ms`, boot, off); err != nil {
			return err
		}
	}
	last := now + s.Timeout.Milliseconds()
	_, err = tx.Exec(`UPDATE set_answers SET expires_at = ? WHERE expires_at > ?`, last, last)
	return err
}

// syncElements makes set_elements name each element of set_answers with its latest expiry, and writes only the rows
// that differ (#219 R154): a refill with nothing to change writes nothing. An expiry is no change: the row stays while
// its answers do, and fwcheck judges expires_at itself (fw.Compare).
func syncElements(tx *sql.Tx) error {
	in, args := inSets()
	if _, err := tx.Exec(`DELETE FROM set_elements WHERE set_name IN `+in+` AND NOT EXISTS (SELECT 1 FROM set_answers a
		WHERE a.set_name = set_elements.set_name AND a.element = set_elements.element)`, args...); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO set_elements SELECT set_name, element, MAX(expires_at) FROM set_answers WHERE true
		GROUP BY set_name, element ON CONFLICT DO UPDATE SET expires_at = excluded.expires_at
		WHERE set_elements.expires_at IS NOT excluded.expires_at`)
	return err
}

// inSets is the SQL "(?,...)" and its args for the dst sets: set_elements also holds fw's rows (port_allow,
// allow_private4/6) with a NULL expiry.
func inSets() (string, []any) {
	args := make([]any, len(Sets))
	for i, v := range Sets {
		args[i] = v
	}
	return `(` + strings.Repeat("?,", len(Sets)-1) + `?)`, args
}

func elements(tx *sql.Tx) (map[string]int64, error) {
	in, args := inSets()
	rows, err := tx.Query(`SELECT set_name, element, expires_at FROM set_elements WHERE set_name IN `+in, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]int64{}
	for rows.Next() {
		var set, el string
		var exp int64
		if err := rows.Scan(&set, &el, &exp); err != nil {
			return nil, err
		}
		m[set+"\x00"+el] = exp
	}
	return m, rows.Err()
}

func splitKey(k string) (Elem, error) {
	set, el, _ := strings.Cut(k, "\x00")
	return ParseElem(set, el)
}

// RefillResult says what a refill changed.
type RefillResult struct {
	Revoked, Expired, Added, Extra, Flows int
}

// AnswerRetention is how long an expired answer is kept: its element is gone, but a flow that began while it was live
// survives expiry (Appendix B), and removing the entry must still find and cut that flow. An answer past it stays while
// its broker still has a TCP flow to it (#219 R151).
const AnswerRetention = 7 * 24 * time.Hour

// ErrNotRecorded is a refill whose COMMIT failed after nft ran and every cut succeeded: rootd.db keeps the rows it had,
// and the kernel holds a subset of them, which fwcheck accepts. The next refill does it all again.
var ErrNotRecorded = errors.New("rootd.db did not record the refill")

func answerElems(tx *sql.Tx, where string, args ...any) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT set_name, element FROM set_answers `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var set, el string
		if err := rows.Scan(&set, &el); err != nil {
			return nil, err
		}
		m[set+"\x00"+el] = true
	}
	return m, rows.Err()
}

// Refill makes the dst sets match rootd.db and the allowlists. An entry that no list names any more is revoked: its
// elements leave the sets and the conntrack entries that carry their set's mark (fw.DstMark) are deleted, which cuts
// the service's established flows at once, even flows whose element already expired. Another broker's and the host's
// flows to the same address and port carry another mark or none, and stay. A list that fails to load names no entry,
// so every broker entry is revoked. Expired answers stay AnswerRetention for that, and longer while a flow to them is
// up (the kernel already dropped their elements; established flows survive expiry). Every live element is re-added
// with its remaining expiry, and any element the kernel holds that is no live rootd.db answer is removed. The row
// changes commit only after nft and every conntrack cut succeeded: until then rootd.db still names the revoked
// answers, so a failed or interrupted refill is retried in full and fwcheck never sees an element whose row is gone.
// rootd runs it before READY=1, on its timer and on an admin notify.
func (s *Service) Refill() (RefillResult, error) {
	var res RefillResult
	s.mu.Lock() // before the lists: a Resolve between their read and the lock would be revoked (#219 R150)
	defer s.mu.Unlock()
	l, lerr := LoadLists(s.Dir)
	if lerr != nil {
		// fail closed (#219 R149): ntfy's entry is rootd's own and reads no list, so it stays
		l = &Lists{}
		lerr = fmt.Errorf("the allowlists do not load, so every broker entry was revoked: %w", lerr)
	}
	now := s.Now().UnixMilli()
	// the kernel's elements, before the transaction: each set's list is an nft run, and rootd.db has one connection,
	// so every task op's write would wait for all of them (#26, C-G7). Under s.mu no Resolve adds an element meanwhile;
	// one that times out meanwhile is destroyed again below, which destroy allows.
	held := map[string][]string{}
	for _, set := range Sets {
		keys, err := s.Nft.List(set)
		if err != nil {
			return res, err
		}
		held[set] = keys
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	if err := s.rebase(tx, now); err != nil {
		return res, err
	}
	before, err := elements(tx)
	if err != nil {
		return res, err
	}
	rows, err := tx.Query(`SELECT DISTINCT entry FROM set_answers`)
	if err != nil {
		return res, err
	}
	var revoked []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return res, err
		}
		svc, e, err := parseEntryKey(k)
		if err != nil || !l.AllowedAny(svc, e) {
			revoked = append(revoked, k)
		}
	}
	rows.Close()
	cutKeys := map[string]bool{}
	for _, k := range revoked {
		m, err := answerElems(tx, `WHERE entry=?`, k)
		if err != nil {
			return res, err
		}
		for el := range m {
			cutKeys[el] = true
		}
		if _, err := tx.Exec(`DELETE FROM set_answers WHERE entry=?`, k); err != nil {
			return res, err
		}
	}
	// an answer past AnswerRetention goes, unless its broker still has a flow to it: removing the entry later must still
	// find and cut that flow (#219 R151)
	aged := now - AnswerRetention.Milliseconds()
	old, err := answerElems(tx, `WHERE expires_at <= ?`, aged)
	if err != nil {
		return res, err
	}
	if len(old) > 0 {
		flows, err := s.TCPFlows()
		if err != nil {
			return res, fmt.Errorf("conntrack dump: %v", err)
		}
		for k := range old {
			el, err := splitKey(k)
			if err != nil {
				return res, err
			}
			if flows[nl.Flow{Dst: el.Addr, Port: el.Port, Mark: fw.DstMark(el.Set)}] {
				continue
			}
			if _, err := tx.Exec(`DELETE FROM set_answers WHERE set_name=? AND element=? AND expires_at <= ?`,
				el.Set, el.Key(), aged); err != nil {
				return res, err
			}
		}
	}
	kept, err := answerElems(tx, ``) // a still-listed entry answers the same addr . port in the set: it stays reachable
	if err != nil {
		return res, err
	}
	if err := syncElements(tx); err != nil {
		return res, err
	}
	named, err := elements(tx)
	if err != nil {
		return res, err
	}

	var cut, gone []Elem
	for k := range cutKeys {
		if kept[k] {
			continue
		}
		el, err := splitKey(k)
		if err != nil {
			return res, err
		}
		cut = append(cut, el)
	}
	for k := range before {
		if _, ok := named[k]; !ok && !cutKeys[k] {
			el, err := splitKey(k)
			if err != nil {
				return res, err
			}
			gone = append(gone, el)
		}
	}
	res.Revoked, res.Expired = len(cut), len(gone)
	var add []Timed
	for k, exp := range named {
		el, err := splitKey(k)
		if err != nil {
			return res, err
		}
		if left := time.Duration(exp-now) * time.Millisecond; left >= time.Second { // shorter: gone before nft runs
			add = append(add, Timed{el, left})
		}
	}
	// elements the kernel holds that are no live answer: past their row's expiry, or never added by rootd. One
	// within fw.ElementSlack of its expiry stays, as fwcheck accepts it.
	for _, set := range Sets {
		for _, k := range held[set] {
			exp, ok := named[set+"\x00"+k]
			if ok && exp > now-fw.ElementSlack.Milliseconds() {
				continue
			}
			el, err := ParseElem(set, k)
			if err != nil {
				return res, err
			}
			if !slices.Contains(cut, el) && !slices.Contains(gone, el) {
				if ok {
					res.Expired++
				} else {
					res.Extra++
				}
				gone = append(gone, el)
			}
		}
	}
	res.Added = len(add)
	if err := s.Nft.Run(DestroyScript(append(cut, gone...)) + AddScript(add, s.Timeout)); err != nil {
		return res, err
	}
	var errs []error
	for _, el := range cut {
		n, err := s.Flows(el.Addr, el.Port, fw.DstMark(el.Set))
		res.Flows += n
		if err != nil {
			errs = append(errs, fmt.Errorf("conntrack delete %s: %v", el.Key(), err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		// only with the lists loaded: a load error stops rootd's start, as it did before this refill revoked
		if lerr == nil {
			err = fmt.Errorf("%w: %v", ErrNotRecorded, err)
		}
		return res, errors.Join(lerr, err)
	}
	return res, lerr
}

// Entries lists the elements rootd.db holds for set (fwcheck's expected state).
func (s *Service) Entries() (map[string][]string, error) {
	rows, err := s.DB.Query(`SELECT entry, set_name, element, expires_at FROM set_answers ORDER BY entry, set_name, element`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string][]string{}
	for rows.Next() {
		var k, set, el string
		var exp int64
		if err := rows.Scan(&k, &set, &el, &exp); err != nil {
			return nil, err
		}
		m[k] = append(m[k], fmt.Sprintf("%s %s expires_at=%d", set, el, exp))
	}
	return m, rows.Err()
}
