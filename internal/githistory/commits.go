package githistory

import (
	"cmp"
	"container/heap"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/shown"
)

// The most that a review shows (vars: tests lower them).
var (
	maxShown = 1000                // commits
	maxMade  = 10_000              // patches that it makes to find the largest of the first list
	maxText  = depreport.MaxReport // bytes of the whole answer

	maxSums     int64 = 2 << 30 // bytes of blobs too large to show that are read for their sums
	maxCompared int64 = 8 << 30 // and of files that are compared with staged ones
)

// commit is one that is new.
type commit struct {
	id       oid
	date     int64
	parents  []oid
	in       int // the number of the first repo that has it, and
	reached  int // of the first one with a branch, a tag or a HEAD that leads to it: none if there is no such one
	covered  bool
	children int // that the order doesn't have yet
	piece
}

const none = math.MaxInt

// repo is the number of the repo that lists c.
func (c *commit) repo() int {
	if c.reached == none {
		return c.in
	}
	return c.reached
}

// list is 0 for the first list, and 1 for the second one.
func (c *commit) list() int {
	if c.reached == none {
		return 0
	}
	return 1
}

// piece is a text of a page.
type piece struct {
	text     string
	size     int64 // of the text once it was made, also if it had to go
	notShown int64 // how much it names and doesn't show
	kept     bool
}

// cost is what text takes in the answer.
func cost(text string) int {
	n := len(text)
	for i := range len(text) {
		if c := text[i]; c == '\n' || c == '"' || c == '\\' {
			n++
		}
	}
	return n
}

// history makes the answer. Its error is a *failure if git stopped in the middle of a store.
func (r *run) history(was, now *tree, old *known, cleared []string) (*depreport.History, error) {
	defer r.close()
	r.news, r.notShown, r.sums, r.compared = map[oid]*commit{}, 0, maxSums, maxCompared
	h := &depreport.History{Dirs: make([]depreport.GitDir, len(now.repos))}
	room := maxText - 1<<20 // for all that isn't text: MaxLeft ids, and what comes next
	for i, p := range now.repos {
		d := &h.Dirs[i]
		if d.Dir = depreport.Shown(p.dir); p.unread != "" {
			if d.Unread = p.unread; p.at != "" {
				d.At = depreport.Shown(p.at)
			}
		} else {
			d.Alone, d.Other = &depreport.Commits{}, &depreport.Commits{}
		}
		room -= cost(d.Dir) + cost(d.At) + 300
	}
	if room < 0 {
		return nil, errors.New("too many git dirs for one answer")
	}
	for _, s := range now.stores {
		if s.unread == "" {
			if err := r.find(s, old.commits, cleared); err != nil {
				return nil, err
			}
		}
	}
	extra, err := r.extras(was, now, old, room/2)
	if err != nil {
		return nil, err
	}
	for _, e := range extra {
		room -= cost(e.text)
		r.notShown += e.notShown
	}
	var lists [2][]*commit
	for _, c := range r.inOrder() {
		d := &h.Dirs[c.repo()]
		if c.covered {
			d.Covered++
			continue
		}
		lists[c.list()] = append(lists[c.list()], c)
		[2]*depreport.Commits{d.Alone, d.Other}[c.list()].Commits++
	}
	if err := r.pick(now, lists, room); err != nil {
		return nil, err
	}
	named := 0
	for n, l := range lists {
		var texts = map[int][]string{}
		for _, c := range l {
			i := c.repo()
			switch d := &h.Dirs[i]; {
			case c.kept:
				texts[i] = append(texts[i], c.text)
				r.notShown += c.notShown
			case named == depreport.MaxLeft:
				d.More++
			default:
				named++
				d.Left = append(d.Left, depreport.LeftOut{OID: c.id.String(), Size: c.size})
			}
		}
		for i, t := range texts {
			slices.Reverse(t) // the oldest first
			[2]*depreport.Commits{h.Dirs[i].Alone, h.Dirs[i].Other}[n].Text = strings.Join(t, "")
		}
	}
	for i, e := range extra {
		if a := h.Dirs[i].Alone; a != nil {
			a.Text += e.text
		}
	}
	h.NotShown = r.notShown
	return h, nil
}

// find takes the commits of s that old lacks, and marks the ones that a branch, a tag or a HEAD of a repo leads to, and those that a
// cleared one does.
func (r *run) find(s *store, old []oid, cleared []string) error {
	users := slices.DeleteFunc(slices.Clone(s.users), func(p *repo) bool { return p.unread != "" })
	if len(users) == 0 {
		return nil
	}
	left := 0
	for _, o := range s.commits {
		if has(old, o) {
			continue
		}
		c := r.news[o]
		if c == nil {
			var err error
			if c, err = r.header(r.reader(s), o); err != nil {
				return err
			}
			r.news[o] = c
		}
		c.in = min(c.in, users[0].number)
		left++
	}
	if left == 0 {
		return nil
	}
	x := r.reader(s)
	reach := walk{r: r, x: x, seen: make([]bool, len(s.commits)), left: left}
	for _, p := range users {
		head, _ := p.refs.Head(&p.common.refs)
		if err := reach.from(append(p.common.refs.Tips(), head), func(c *commit) { c.reached = min(c.reached, p.number) }); err != nil {
			return err
		}
	}
	signed := walk{r: r, x: x, seen: make([]bool, len(s.commits)), left: left}
	return signed.from(cleared, func(c *commit) { c.covered = true })
}

// header reads what the order of the commits needs of o.
func (r *run) header(x *reader, o oid) (*commit, error) {
	c := &commit{id: o, in: none, reached: none}
	got, err := x.Commit(o.String())
	if err != nil { // git calls it a commit, and it isn't as git writes one
		return c, x.lost()
	}
	for _, id := range got.Parents {
		if p, ok := parse(id); ok {
			c.parents = append(c.parents, p)
		}
	}
	_, when := gitdir.Ident(got.Committer.Text)
	sec, _, _ := strings.Cut(when, " ")
	c.date, _ = strconv.ParseInt(sec, 10, 64) // a task picks it: it says only which one comes first
	return c, nil
}

// walk goes from some commits of a store to all that these lead to, the newest first, until it was at each new one.
type walk struct {
	r    *run
	x    *reader
	seen []bool // by the place in the store's list
	left int    // new ones that it wasn't at
	next byDate
}

func (w *walk) from(ids []string, mark func(*commit)) error {
	come := func(o oid) error {
		i, ok := slices.BinarySearchFunc(w.x.s.commits, o, oid.compare)
		if !ok || w.seen[i] {
			return nil
		}
		w.seen[i] = true
		c := w.r.news[o]
		if c != nil {
			mark(c)
			w.left--
		} else {
			w.x.timer.Reset(gitTime)
			var err error
			if c, err = w.r.header(w.x, o); err != nil {
				return err
			}
		}
		heap.Push(&w.next, c)
		return nil
	}
	for _, id := range ids {
		o, err := w.peeled(id)
		if err == nil {
			err = come(o)
		}
		if err != nil {
			return err
		}
	}
	for w.left > 0 && len(w.next) > 0 {
		for _, p := range heap.Pop(&w.next).(*commit).parents {
			if err := come(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// peeled is what the tag id is of in the end, or id itself.
func (w *walk) peeled(id string) (oid, error) {
	for {
		o, _ := parse(id)
		if !has(w.x.s.tags, o) {
			return o, nil
		}
		t, err := w.x.tag(id)
		if err != nil {
			return o, err
		}
		id = t.of
	}
}

// byDate is a heap of commits, the newest one on top.
type byDate []*commit

func (h byDate) Len() int      { return len(h) }
func (h byDate) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h byDate) Less(i, j int) bool {
	a, b := h[i], h[j]
	return cmp.Or(cmp.Compare(b.date, a.date), cmp.Compare(a.repo(), b.repo()), a.id.compare(b.id)) < 0
}
func (h *byDate) Push(x any) { *h = append(*h, x.(*commit)) }
func (h *byDate) Pop() any {
	x := (*h)[len(*h)-1]
	*h = (*h)[:len(*h)-1]
	return x
}

// inOrder is the new commits, each before its parents, and else the newest first.
func (r *run) inOrder() []*commit {
	for _, c := range r.news {
		c.children = 0
	}
	parents := func(c *commit, do func(*commit)) {
		for _, p := range c.parents {
			if c := r.news[p]; c != nil {
				do(c)
			}
		}
	}
	for _, c := range r.news {
		parents(c, func(p *commit) { p.children++ })
	}
	var next byDate
	for _, c := range r.news {
		if c.children == 0 {
			next = append(next, c)
		}
	}
	heap.Init(&next)
	out := make([]*commit, 0, len(r.news))
	for len(next) > 0 {
		c := heap.Pop(&next).(*commit)
		out = append(out, c)
		parents(c, func(p *commit) {
			if p.children--; p.children == 0 {
				heap.Push(&next, p)
			}
		})
	}
	return out
}

// byText is a heap of commits, the one with the longest text on top.
type byText struct{ byDate }

func (h byText) Less(i, j int) bool {
	a, b := h.byDate[i], h.byDate[j]
	return cmp.Or(cmp.Compare(b.size, a.size), a.id.compare(b.id)) < 0
}

// pick makes the texts that the page shows, within room. The first list goes before the second. Of the first one the longest texts are
// left out, because a task that hides a commit picks its date. Of the second one it is the oldest commits.
func (r *run) pick(now *tree, lists [2][]*commit, room int) error {
	var alone byText
	whole := room
	for _, c := range lists[0][:min(len(lists[0]), maxMade)] {
		if err := r.write(now, c, whole); err != nil {
			return err
		}
		if !c.kept {
			continue
		}
		heap.Push(&alone, c)
		for room -= cost(c.text); room < 0 || len(alone.byDate) > maxShown; {
			x := heap.Pop(&alone).(*commit)
			room += cost(x.text)
			x.text, x.kept = "", false
		}
	}
	left := maxShown - len(alone.byDate)
	whole = room
	for _, c := range lists[1] {
		if left == 0 {
			break
		}
		if err := r.write(now, c, whole); err != nil {
			return err
		}
		if !c.kept {
			continue // there was never room for it
		}
		if n := cost(c.text); n > room {
			c.text, c.kept = "", false
			break
		} else {
			room -= n
		}
		left--
	}
	return nil
}

// errRoom ends a patch that takes more room than there is.
var errRoom = errors.New("no room")

// write makes the text of c: what it says of itself, and its patch against its first parent. It leaves c as it is if nobody can read c,
// and if the text takes more than room.
func (r *run) write(now *tree, c *commit, room int) error {
	x := r.reader(r.storeOf(now, c))
	id := c.id.String()
	got, err := x.Commit(id)
	if err != nil {
		return x.lost()
	}
	says := shown.CommitOf(got)
	own, _, cut, coded := says.Own()
	var b strings.Builder
	p := piece{kept: true}
	for _, not := range []bool{cut, coded} { // the text says so itself
		if not {
			p.notShown++
		}
	}
	above, old := shown.Against(int64(got.AllParents), ""), ""
	if got.AllParents > 0 {
		first := got.Parents[0]
		above = shown.Against(int64(got.AllParents), first)
		parent, bad := x.Commit(first)
		kind, _, err := x.kind(first)
		if err != nil {
			return err
		}
		if old = parent.Tree; bad != nil {
			why := "can't be read"
			if kind == "" {
				why = "isn't here"
			}
			above = "patch against the empty tree, because its first parent " + first + " " + why
		}
	}
	var lines []string
	add := func(line string, not bool) error {
		if lines = append(lines, line); not {
			p.notShown++
		}
		if room -= cost(line); room < 0 {
			return errRoom
		}
		return nil
	}
	err = x.AllChanges(old, got.Tree, func(g gitdir.Change) error {
		change, err := shown.ChangeOf(g, x.blob)
		if err != nil {
			return err
		}
		not := change.Hidden || change.Item != ""
		if change.Item == "" && not {
			seen, err := r.inFiles(now, c, g)
			if err != nil {
				return err
			}
			not = !seen
		}
		return add(change.Lines(g.Path.Text), not)
	}, func(b *gitdir.Broken) error {
		line, err := x.unreadDir(b)
		if err != nil {
			return err
		}
		return add(line, true)
	})
	var much gitdir.TooMuch
	if errors.As(err, &much) {
		err = add("the rest isn't shown, because this commit "+string(much)+"\n", true)
	}
	switch lost := x.lost(); {
	case lost != nil:
		return lost
	case err == errRoom:
		return nil
	case err != nil:
		return err
	}
	if above += ":"; len(lines) == 0 {
		above += " no file changed"
	}
	head := "commit " + id + "\n" + own + above + "\n"
	if room -= cost(head); room < 0 {
		return nil
	}
	b.WriteString(head)
	for _, line := range lines {
		b.WriteString(line)
	}
	p.text = b.String()
	p.size = int64(len(p.text))
	c.piece = p
	return nil
}

// inFiles reports whether a work tree of the repo has at the path of g what c makes of it. Then the list doesn't count it: the review of
// the files has it, and counts it if it doesn't show there.
func (r *run) inFiles(now *tree, c *commit, g gitdir.Change) (bool, error) {
	id, ok := parse(g.NewID)
	if !ok || g.Path.Cut() {
		return false, nil
	}
	e := &extra{r: r, t: now, p: now.repos[c.repo()]}
	for _, p := range now.repos {
		if p.common == e.p.common && len(e.work) < maxWork {
			e.work = append(e.work, now.work()[p.dir]...)
		}
	}
	return e.inWork(item{mode: g.NewMode, id: id}, g.Path.Text)
}

// storeOf is a store that has c.
func (r *run) storeOf(now *tree, c *commit) *store { return now.repos[c.repo()].store() }
