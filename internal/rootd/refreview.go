package rootd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/controlpaths"
	"agentbox/internal/git"
	"agentbox/internal/gitdir"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/shown"
	"agentbox/internal/wsfs"
)

// The review of a branch (#956; ARCHITECTURE.md §7 step 1): all that its commits hold since it was last clean, which agentbox-git
// says (internal/git/refread.go). The page has the files of the branch against those of the base, and then each commit against its
// first parent: a text that one commit adds and the next one removes is still in the history, where a later task can read it.
//
// rootd reads by the ids of two commits, so it takes no lock, and a push meanwhile changes nothing here. For the same reason the
// answer needs no digest of the control paths: the approval names a commit, and its files steer no task before they are in a
// workspace, whose review asks for one.

// The tainted branches of an agent, in the review of its workspace. Vars: tests lower them.
var (
	refsWait    = 30 * time.Second // for all of them
	maxBranches = 1 << 14          // that it asks auditd about
)

const maxSummed = 1 << 30 // bytes of a blob whose SHA-256 shows: agentbox-git has 2 minutes for one

// branch is a branch of an agent's local repo.
type branch struct{ subject, agent, project, ref string }

// branchOf is the branch that the taint subject names: main, or one that the agent's tasks may push to. Nothing in a subject that
// passes means anything to a shell, so a command with it is safe to paste.
func branchOf(subject string) (branch, bool) {
	rest, ok := strings.CutPrefix(subject, "ref:")
	repo, ref, _ := strings.Cut(rest, ":")
	agent, project, _ := strings.Cut(repo, "/")
	if !ok || !accounts.ValidName(agent) || !git.ValidProject(project) || ref != "refs/heads/main" && !git.InNamespace(agent, ref) {
		return branch{}, false
	}
	return branch{subject, agent, project, ref}, true
}

// TaintedBranch is a branch that taints whoever fetches it or pushes to its repo.
type TaintedBranch struct {
	Subject string `json:"subject"`
	OID     string `json:"oid"`
	Read    bool   `json:"read,omitempty"` // the same command has just shown it
}

// taintedBranches are the branches of agent that a tainted push or merge updated and that auditd still has as tainted. unknown is
// whether one can be missing.
func (s *server) taintedBranches(ctx context.Context, agent string) (tainted []TaintedBranch, unknown bool) {
	ctx, cancel := context.WithTimeout(ctx, refsWait)
	defer cancel()
	var found []TaintedBranch
	g, err := openGit(ctx)
	if err == nil {
		defer g.close()
		err = g.list(map[string]any{"call": "ref.list", "agent": agent}, "refs", func(m map[string]any) error {
			project, _ := m["project"].(string)
			ref, _ := m["ref"].(string)
			oid, _ := m["oid"].(string)
			b, ok := branchOf(git.RefSubject(agent, project, ref))
			switch {
			case !ok || !git.ValidOID(oid):
				unknown = true
			case len(found) == maxBranches:
				return fmt.Errorf("there are more than %d", maxBranches)
			default:
				found = append(found, TaintedBranch{Subject: b.subject, OID: oid})
			}
			return nil
		})
	}
	if err != nil {
		log.Printf("taint.review: the tainted branches of %s: %s", agent, escaped(masked(err.Error())))
		unknown = true
	}
	for some := range slices.Chunk(found, 1000) { // one taintOf has 3 seconds for all that it asks
		if ctx.Err() != nil {
			return tainted, true
		}
		subjects := make([]string, len(some))
		for i, b := range some {
			subjects[i] = b.Subject
		}
		known := s.taintOf(subjects)
		for _, b := range some {
			if k := known[b.Subject]; k == nil {
				unknown = true
			} else if k.Tainted {
				tainted = append(tainted, b)
			}
		}
	}
	return tainted, unknown
}

// branchLines name each of bs with the command that reviews it, unless the person has just read it.
func branchLines(bs []TaintedBranch, unknown bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		read := 0
		for _, b := range bs {
			how := "agentbox taint review " + b.Subject
			if b.Read {
				read++
				how = "you just reviewed it"
			}
			if !yield(b.Subject + " at " + b.OID + ": " + how + "\n") {
				return
			}
		}
		first := "review these first"
		switch {
		case read > 0 && read == len(bs):
			first = "sign their clears too"
		case read > 0:
			first = "review the others first, and sign all the clears"
		}
		if len(bs) > 0 && !yield(first+": the next fetch of one taints the workspace again\n") {
			return
		}
		if unknown {
			yield("agentbox-git or auditd didn't answer for all of them, so one can be missing here\n")
		}
	}
}

// gitReader asks agentbox-git for what one review reads, on one connection, which closes once the review has to end. An answer has
// what tasks wrote. One that isn't as it should be is an error: a review never leaves out in silence what it can't read.
type gitReader struct {
	c    net.Conn
	in   *bufio.Reader // of c
	stop func() bool
}

func openGit(ctx context.Context) (*gitReader, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "unix", svcDir+"/svc-git.sock")
	if err != nil {
		return nil, err
	}
	return &gitReader{c, bufio.NewReader(c), context.AfterFunc(ctx, func() { c.Close() })}, nil
}

func (g *gitReader) close() {
	g.stop()
	g.c.Close()
}

// ask is the answer to one call, a line of at most most bytes.
func (g *gitReader) ask(req map[string]any, most int) (map[string]any, error) {
	if _, err := g.c.Write(svcLine(req)); err != nil {
		return nil, err
	}
	return g.answer(most)
}

// answer is the next line of at most most bytes.
func (g *gitReader) answer(most int) (map[string]any, error) {
	line, err := lineIn(g.in, most)
	if err != nil {
		return nil, err
	}
	var rep map[string]any
	if err := json.Unmarshal(line, &rep); err != nil {
		return nil, err
	}
	if rep["ok"] != true {
		if much, is := rep["tooMuch"].(string); is {
			return nil, gitdir.TooMuch(much)
		}
		if word, is := rep["refused"].(string); is {
			return nil, &reviewRefusal{word, escaped(masked(str(rep, "detail")))}
		}
		return nil, fmt.Errorf("%v", rep["error"])
	}
	return rep, nil
}

// list asks for a list page by page, and gives each its entries. It is name in the answers. The next page starts after as many entries
// as came, or after the last branch: one that is deleted meanwhile moves the others.
func (g *gitReader) list(req map[string]any, name string, each func(m map[string]any) error) error {
	for n := 0; ; {
		req["after"] = n
		rep, err := g.ask(req, maxReply)
		if err != nil {
			return err
		}
		page, ok := rep[name].([]any)
		if !ok || len(page) == 0 && rep["more"] == true {
			return notRight(name)
		}
		for _, e := range page {
			m, _ := e.(map[string]any)
			if err := each(m); err != nil {
				return err
			}
		}
		if n += len(page); rep["more"] != true {
			return nil
		}
		if last, _ := page[len(page)-1].(map[string]any); name == "refs" {
			req["project"], req["ref"] = last["project"], last["ref"]
		}
	}
}

func notRight(what string) error { return fmt.Errorf("its answer has no right %s", what) }

// number is the count or the size name of m.
func number(m map[string]any, name string) (int64, error) {
	f, ok := m[name].(float64)
	if n := int64(f); ok && f >= 0 && f < 1<<53 && float64(n) == f {
		return n, nil
	}
	return 0, notRight(name)
}

// textIn is the text name of m: base64 in name+"B64" if it isn't UTF-8, and with its size in name+"Size" if it is cut.
func textIn(m map[string]any, name string) (gitdir.Text, error) {
	text, ok := m[name].(string)
	if m[name+"B64"] != nil {
		b64, coded := m[name+"B64"].(string)
		b, err := base64.StdEncoding.DecodeString(b64)
		text, ok = string(b), coded && err == nil && m[name] == nil
	}
	t := gitdir.Text{Text: text, Size: int64(len(text))}
	if ok && m[name+"Size"] != nil {
		n, err := number(m, name+"Size")
		t.Size, ok = n, err == nil && n > t.Size
	}
	if !ok {
		return gitdir.Text{}, notRight(name)
	}
	return t, nil
}

// refChange is a path that two commits don't have alike, on the page.
type refChange struct {
	gitdir.Change
	bytes int64  // of its new side, once that is read
	again bool   // a commit's: the files have it too
	item  string // why it is a high-risk item, even if its text shows
}

// listCost is what the line of a path counts before anything else is known of it.
func (p *refChange) listCost() int { return len(p.Path.Text) + lineCost }

// pathIn is an entry of ref.files.
func pathIn(m map[string]any) (*refChange, error) {
	path, err := textIn(m, "path")
	if err != nil || path.Text == "" {
		return nil, notRight("path")
	}
	p := &refChange{Change: gitdir.Change{Path: path}}
	for _, at := range []struct {
		side string
		mode *uint32
		id   *string
	}{{"old", &p.OldMode, &p.OldID}, {"new", &p.NewMode, &p.NewID}} {
		side := at.side
		if m[side+"Mode"] == nil && m[side+"Oid"] == nil {
			continue
		}
		mode, _ := m[side+"Mode"].(string)
		id, _ := m[side+"Oid"].(string)
		n, err := strconv.ParseUint(mode, 8, 32)
		if err != nil || !git.ValidOID(id) {
			return nil, notRight(side + " side of a path")
		}
		*at.mode, *at.id = uint32(n), id
	}
	if p.OldID+p.NewID == "" {
		return nil, notRight("side of a path")
	}
	return p, nil
}

// refCommit is a commit on the page.
type refCommit struct {
	oid, line string
	own       *pathChange // what it says of itself: a text that can have to go, as the diff of a file
	ownBytes  int64
	cut       bool // agentbox-git sent only the start of some of that
	coded     bool // git log shows other texts than that
	above     string
	patch     []*pathChange
}

const (
	ownText = "its author, headers and message" // what a line calls all that a commit says of itself
	asAbove = "as in the files above"           // and a change of it that the page has already
)

// commitIn is an entry of ref.log, and the id of the commit's first parent, "" for none.
func commitIn(m map[string]any) (c *refCommit, parent string, err error) {
	c = &refCommit{}
	c.oid, _ = m["oid"].(string)
	tainted, isBool := m["tainted"].(bool)
	parents, isList := m["parents"].([]any)
	right := isBool && isList && git.ValidOID(c.oid)
	for i, p := range parents {
		id, _ := p.(string)
		if right = right && git.ValidOID(id); i == 0 {
			parent = id
		}
	}
	n := int64(len(parents))
	if m["parentsSize"] != nil { // there are more
		all, err := number(m, "parentsSize")
		right, n = right && err == nil && all > n, all
	}
	if !right {
		return nil, "", notRight("commit")
	}
	if c.line = "commit " + c.oid + ", which no tainted push brought in\n"; tainted {
		c.line = "commit " + c.oid + ", which a tainted push brought in\n"
	}
	c.above = shown.Against(n, parent)
	return c, parent, c.says(m)
}

// says takes what the commit m says of itself.
func (c *refCommit) says(m map[string]any) (err error) {
	var says shown.Commit
	if says.When, _ = m["authorTime"].(string); m["authorTime"] != "" {
		if _, ok := shown.Time(says.When); !ok {
			return notRight("authorTime")
		}
	}
	if says.Author, err = textIn(m, "author"); err != nil {
		return err
	}
	for i, name := range []string{"committer", "headers"} {
		if m[name] == nil && m[name+"B64"] == nil {
			continue
		}
		text, err := textIn(m, name)
		if err != nil {
			return err
		}
		*[]**gitdir.Text{&says.Committer, &says.Headers}[i] = &text
	}
	if says.Message, err = textIn(m, "message"); err != nil {
		return err
	}
	c.own = &pathChange{}
	c.own.text, c.ownBytes, c.cut, c.coded = says.Own()
	c.own.file = &sides{Words: ownText, Size: [2]int64{-1, c.ownBytes}}
	return nil
}

// refReading is the review of a branch while it reads.
type refReading struct {
	branch
	g         *gitReader
	oid, base string
	commits   int64 // that oid reaches and base doesn't

	entries, lines int   // left of reviewEntries and reviewLines
	content        int64 // left of reviewContent, for the sums of large blobs
	texts          heaviest

	files, control, others  []*pathChange // of the branch against the base: all of them, and the two kinds
	attributes              []inherited
	log                     []*refCommit
	hidden                  []string // lines
	items                   int64    // that don't show in full
	added, changed, deleted int64
	diff                    diffLines // the paths alone, for the approval
}

// showBranch shows what the commits of b hold since it was last clean.
func (s *server) showBranch(v *openReview, b branch, human string) (*answered, error) {
	if t := s.tasks; t.fenced != nil && t.fenced() {
		return nil, &reviewRefusal{word: "quota_fence"}
	}
	ctx, cancel := context.WithTimeout(v.ctx, reviewTime)
	defer cancel()
	end, _ := ctx.Deadline()
	why := func(err error) error { // what the review ends with because of err
		var no *reviewRefusal
		var much gitdir.TooMuch
		switch {
		case err == nil || errors.As(err, &no):
			return err
		case v.ctx.Err() != nil:
			return context.Cause(v.ctx)
		case ctx.Err() != nil || time.Until(end) <= 0: // openGit goes by the clock, and ctx's timer can be late
			return b.tooMuch(wsfs.TooSlow)
		case errors.As(err, &much):
			return b.tooMuch(escaped(masked(string(much))))
		}
		return &reviewRefusal{"git_unavailable", escaped(masked(err.Error()))}
	}
	// auditd first, so the commit is no older than the taint that the clear binds. The other way round, a push in between could taint a
	// clean branch, and the page would show what it held before.
	taint := s.taintOf([]string{b.subject})[b.subject]
	g, err := openGit(ctx)
	if err != nil {
		return nil, why(err)
	}
	defer g.close()
	r := &refReading{branch: b, g: g, entries: reviewEntries, lines: reviewLines, content: reviewContent, texts: heaviest{left: reviewText}}
	if err := why(r.open()); err != nil {
		return nil, err
	}
	if taint == nil {
		return nil, &reviewRefusal{word: "audit_unavailable"}
	}
	if !taint.Tainted {
		return &answered{clean: reply{"ok": true, "clean": true, "subject": b.subject, "commits": r.commits}}, nil
	}
	if err := s.endEarlier(v, human); err != nil {
		return nil, err
	}
	log.Printf("taint.review: commit %s of %s, epoch %d", r.oid, b.subject, taint.Epoch)
	if err := why(r.read()); err != nil {
		return nil, err
	}
	head := ReviewHead{Subject: b.subject, OID: r.oid, Base: r.base, Epoch: taint.Epoch, Since: taint.Since, Source: taintSource(taint.Source),
		Added: r.added, Changed: r.changed, Deleted: r.deleted, NotShown: r.items, ControlPaths: int64(len(r.control)), Commits: &r.commits,
		HighRisk: r.items, Branches: []TaintedBranch{}}
	if err := v.show(head, r.page); err != nil {
		return nil, err
	}
	page := readPage{oid: r.oid, out: map[string]bool{}}
	for _, c := range r.files {
		if c.hidden && len(page.out) <= outMax {
			page.out[c.rel] = true
		}
	}
	if len(page.out) > outMax {
		page.out = nil
	}
	s.reviews.mu.Lock()
	v.page = page
	s.reviews.mu.Unlock()
	return &answered{head: head, bound: head.bound("", "", r.diff.text())}, nil
}

// tooMuch is the refusal of a branch that is too large to review.
func (b branch) tooMuch(why string) error {
	way := "if nobody needs the branch, have a task delete it"
	if b.ref == "refs/heads/main" {
		way = "no task can delete main, so have one push what you need of it to a new repo"
	}
	return &reviewRefusal{"too_many_paths", "the branch " + why + ". Another commit doesn't make it smaller: " + way}
}

// call is a call about the branch's repo.
func (r *refReading) call(name string, args ...any) map[string]any {
	m := map[string]any{"call": name, "agent": r.agent, "project": r.project}
	for i := 0; i < len(args); i += 2 {
		m[args[i].(string)] = args[i+1]
	}
	return m
}

// open finds the commit of the branch, and the one at which it was last clean.
func (r *refReading) open() error {
	m, err := r.g.ask(r.call("ref.open", "ref", r.ref), maxReply)
	if err != nil {
		if err.Error() == "no_ref" {
			return &reviewRefusal{word: "bad_subject"}
		}
		return err
	}
	r.oid, _ = m["oid"].(string)
	base, sent := m["base"].(string)
	if r.base = base; !sent || !git.ValidOID(r.oid) || base != "" && !git.ValidOID(base) {
		return notRight("commit")
	}
	r.commits, err = number(m, "commits")
	return err
}

// read reads all that the page shows. The texts of control paths have room first. The other files and the commits share what is
// left, and the longest texts of both have to go first, so many large files can't push out a small commit.
func (r *refReading) read() (err error) {
	if r.files, err = r.between(r.base, r.oid); err != nil {
		return err
	}
	// git has an empty directory where its files would be, so a comes after a.txt
	slices.SortStableFunc(r.files, func(a, b *pathChange) int { return strings.Compare(a.rel, b.rel) })
	if err := r.sort(); err != nil {
		return err
	}
	if err := r.show(r.control); err != nil {
		return err
	}
	r.texts.kept()
	if err := r.show(r.others); err != nil {
		return err
	}
	if err := r.readLog(); err != nil {
		return err
	}
	return r.finish()
}

// paths gives each the paths that the commits from and to don't have alike, or all of to's if from is "".
func (r *refReading) paths(from, to string, each func(p *refChange) error) error {
	return r.g.list(r.call("ref.files", "from", from, "to", to), "files", func(m map[string]any) error {
		if r.entries--; r.entries < 0 {
			return r.tooMuch("has too many files (agentbox reads at most 2,000,000 names in all its commits)")
		}
		p, err := pathIn(m)
		if err != nil {
			return err
		}
		return each(p)
	})
}

// between lists what the commit to has changed since from.
func (r *refReading) between(from, to string) (cs []*pathChange, err error) {
	err = r.paths(from, to, func(p *refChange) error {
		cs = append(cs, &pathChange{rel: p.Path.Text, class: project, ref: p})
		return r.take(p.listCost())
	})
	return cs, err
}

// inherited is a .gitattributes that commits of the branch have from before the branch, so none of their patches shows it.
type inherited struct{ path, id, words string }

// inherits notes one, the side t of p, with the words for a page that has to name it.
func (r *refReading) inherits(p *refChange, t int, words string) error {
	_, id := p.Side(t)
	r.attributes = append(r.attributes, inherited{p.Path.Text, id, words})
	return r.take(p.listCost())
}

// take takes n of what the lines can count.
func (r *refReading) take(n int) error {
	if r.lines -= n; r.lines < 0 {
		return r.tooMuch(wsfs.TooLong)
	}
	return nil
}

// sort finds the control paths among the files. In a venv or a bare repo it depends on what else is there, so this reads the names of
// all the files that the branch has, beside those that it deleted. The start of a long path has the same directories as all of it, so
// it counts too, and a last name that is only the start of one can but make more of them control paths.
func (r *refReading) sort() error {
	enough := errors.New("enough")
	changed := map[string]bool{}
	var failed error
	roots, err := controlpaths.RootsOf(func(yield func(string) bool) {
		see := func(p *refChange) error {
			if !yield(p.Path.Text) {
				return enough
			}
			return nil
		}
		for _, c := range r.files {
			if shown.IsAttributes(c.ref.Change, 1) {
				changed[c.rel] = true
			}
			if shown.IsAttributes(c.ref.Change, 0) && r.commits > 1 {
				if failed = r.inherits(c.ref, 0, "old version, "+shown.Recodes+" of an earlier commit"); failed != nil {
					return
				}
			}
			if failed = see(c.ref); failed != nil {
				return
			}
		}
		if r.base != "" { // else these are all
			failed = r.paths("", r.oid, func(p *refChange) error {
				if shown.IsAttributes(p.Change, 1) && !changed[p.Path.Text] {
					if err := r.inherits(p, 1, "unchanged, "+shown.Recodes); err != nil {
						return err
					}
				}
				return see(p)
			})
		}
	})
	switch {
	case failed != nil && failed != enough:
		return failed
	case err != nil:
		return r.tooMuch(err.Error())
	}
	for _, c := range r.files {
		if !roots.Is(c.rel) {
			r.others = append(r.others, c)
		} else {
			c.class = control
			r.control = append(r.control, c)
		}
	}
	return nil
}

// show takes cs into the page, with what it finds out about each.
func (r *refReading) show(cs []*pathChange) error {
	for _, c := range cs {
		if err := r.look(c); err != nil {
			return err
		}
		if c.words = comma(c.words, c.ref.item); c.file != nil { // whose words stay if its text has to go
			c.file.Words = comma(c.file.Words, c.ref.item)
		}
		r.texts.take(c, func(_ *pathChange, n int) { r.lines -= n })
		c.hidden = c.hidden || c.ref.item != ""
		if err := r.take(c.cost() - c.ref.listCost()); err != nil {
			return err
		}
	}
	return nil
}

// inFiles is whether c, a change that a commit made, is one of the files of the branch too, both sides of it. Then the page has it
// already, and says so. An empty directory that took a file's name, or gave it one, comes after that file and shows again.
func (r *refReading) inFiles(c *pathChange) bool {
	i, found := slices.BinarySearchFunc(r.files, c.rel, func(f *pathChange, rel string) int { return strings.Compare(f.rel, rel) })
	return found && r.files[i].ref.Change == c.ref.Change
}

// look finds out what the page shows of c.
func (r *refReading) look(c *pathChange) error {
	p := c.ref
	if p.again && p.NewID != "" && !p.Path.Cut() {
		c.verb, c.words, c.dir = "change,", asAbove, shown.Mode(p.NewMode).IsDir()
		if p.OldID == "" {
			c.verb = "add,"
		}
		return nil
	}
	got, err := shown.ChangeOf(p.Change, r.blob)
	if err != nil {
		return err
	}
	c.verb, c.words, c.more, c.text, c.file, c.dir, c.hidden = got.Verb, got.Words, got.More, got.Text, got.Sides, got.Dir, got.Hidden
	p.item, p.bytes = got.Item, got.Bytes
	return nil
}

// blob reads the blob id. Without sum there is none for one of over 1 MiB.
func (r *refReading) blob(id string, sum bool) (b shown.Blob, err error) {
	m, err := r.g.ask(r.call("ref.blob", "oid", id), 2*maxReply)
	if err != nil {
		return b, err
	}
	if b.Size, err = number(m, "size"); err != nil {
		return b, err
	}
	b.Large = b.Size > reviewFile
	if b64, sent := m["data"].(string); sent || b.Size <= maxReply {
		data, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || !sent || int64(len(data)) != b.Size {
			return b, notRight("data")
		}
		sum := sha256.Sum256(data)
		b.Sum, b.Text = string(sum[:]), string(data)
		return b, nil
	}
	if !sum || b.Size > min(maxSummed, r.content) {
		return b, nil
	}
	r.content -= b.Size
	if m, err = r.g.ask(r.call("ref.blob", "oid", id, "sum", true), maxReply); err != nil {
		return b, err
	}
	digits, _ := m["sha256"].(string)
	raw, err := hex.DecodeString(digits)
	if err != nil || len(raw) != sha256.Size {
		return b, notRight("sha256")
	}
	b.Sum = string(raw)
	return b, nil
}

// readLog reads the commits, and the patch of each.
func (r *refReading) readLog() error {
	wrong := notRight("list of commits")
	seen, older := map[string]bool{}, map[string]bool{"": true, r.base: true}
	last := ""
	err := r.g.list(r.call("ref.log", "base", r.base, "oid", r.oid, "limit", 1000), "commits", func(m map[string]any) error {
		c, parent, err := commitIn(m)
		if err != nil {
			return err
		}
		if last = c.oid; seen[last] {
			return wrong
		}
		seen[last] = true
		r.log = append(r.log, c)
		r.texts.take(c.own, func(_ *pathChange, n int) { r.lines -= n })
		if r.commits == 1 && parent == r.base && len(r.files) > 0 { // it is all that the branch changed
			c.above += ": " + asAbove + "\n"
			return r.take(cost(c.line+c.above) + c.own.cost())
		}
		if !seen[parent] && !older[parent] { // it starts from a commit that the base has too
			older[parent] = true
			if err := r.paths(r.base, parent, func(p *refChange) error {
				if !shown.IsAttributes(p.Change, 1) {
					return nil
				}
				return r.inherits(p, 1, "unchanged since commit "+parent+", "+shown.Recodes)
			}); err != nil {
				return err
			}
		}
		if c.patch, err = r.between(parent, c.oid); err != nil {
			return err
		}
		if c.above += ":"; len(c.patch) == 0 {
			c.above += " no file changed"
		}
		c.above += "\n"
		if err := r.take(cost(c.line+c.above) + c.own.cost()); err != nil {
			return err
		}
		for _, p := range c.patch {
			p.ref.again = r.inFiles(p)
		}
		return r.show(c.patch)
	})
	if err == nil && (int64(len(r.log)) != r.commits || r.commits > 0 && last != r.oid) {
		return wrong
	}
	return err
}

// finish counts what is on the page, and names what isn't, now that no text has to go any more.
func (r *refReading) finish() error {
	for _, c := range r.files {
		verb := c.verb
		switch verb {
		case "add":
			r.added++
		case "delete":
			r.deleted++
		default:
			r.changed++
		}
		if p := c.ref.Path; p.Cut() {
			verb = fmt.Sprintf("%s, the start of a path of %d bytes:", verb, p.Size)
		}
		r.diff.add(c.class == control, verb+" "+c.path())
	}
	r.hidden, r.items = hiddenLines(slices.Values(r.files))
	recode := map[string]bool{} // by the id of a blob
	for _, a := range r.attributes {
		does, read := recode[a.id]
		if !read {
			b, err := r.blob(a.id, false)
			if err != nil {
				return err
			}
			does = b.Recodes()
			recode[a.id] = does
		}
		if does {
			r.hidden = append(r.hidden, (&pathChange{rel: a.path}).line(a.words))
			r.items++
		}
	}
	for _, c := range r.log {
		var lacks []string
		var files, bytes int64
		for _, f := range c.patch {
			if f.hidden {
				files, bytes = files+1, bytes+f.ref.bytes
			}
		}
		if files > 0 {
			lacks = append(lacks, many(files, "file"))
		}
		if c.cut || c.own.hidden {
			lacks, bytes = append(lacks, ownText), bytes+c.ownBytes
		}
		if c.coded {
			lacks = append(lacks, "what git log makes of its texts")
		}
		if len(lacks) == 0 {
			continue
		}
		line := "commit " + c.oid + ", not shown in full: " + strings.Join(lacks, " and ")
		if bytes > 0 {
			line += ", " + many(bytes, "byte")
		}
		r.hidden = append(r.hidden, line+"\n")
		r.items++
	}
	for _, line := range r.hidden {
		if err := r.take(cost(line)); err != nil {
			return err
		}
	}
	return nil
}

func (r *refReading) page(out func(part, text string) error) error {
	return inParts(out,
		part{notShown, ": " + many(r.items, "high-risk item"), slices.Values(r.hidden)},
		part{ControlPart, fmt.Sprintf(": %d", len(r.control)), changeLines(r.control, "")},
		part{"files", "", changeLines(r.others, "")},
		part{"commits", fmt.Sprintf(": %d", r.commits), r.commitLines})
}

func (r *refReading) commitLines(yield func(string) bool) {
	switch {
	case len(r.log) > 0:
	case r.ref == "refs/heads/main": // only a merge or an import moves it
		yield("no new commit: a merge or an import tainted main, but each commit of main that came from a tainted task has been reviewed\n")
	default:
		yield("no new commit: a tainted push only made this branch or moved it, or it came with an import. The box doesn't record where it pointed before\n")
	}
	for _, c := range r.log {
		own := c.own.text
		if c.own.hidden {
			own = c.own.words + "\n"
		}
		if !yield(c.line + own + c.above) {
			return
		}
		for s := range changeLines(c.patch, "") {
			if !yield(s) {
				return
			}
		}
	}
}
