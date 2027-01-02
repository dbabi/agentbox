package rootd

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"

	"agentbox/internal/rootd/gens"
)

// updateRoom is what an update of agentbox needs on the pool above disk.reserve_bytes: the new release, the files of its own
// in the new system, and what it writes while it is on trial. The copies of the data share what stays as it is.
const updateRoom = 1 << 30

// UpdateState is what rootd's side of the box says before an update of agentbox (#1167).
type UpdateState struct {
	Busy    string // why the box can't take one now, "" if it can
	Room    string // what there is too little room for, "" if there is enough: asked before the build, which then takes it
	LastGen int    // the highest number that rootd has given a generation
	Tasks   int    // how many run
}

// BeforeUpdate reads the UpdateState, from the rootd.db at path too. It opens that one only to read: the new release asks,
// which must not bring the database to its own form before the restart. And it asks no daemon, as an update can be what
// repairs rootd.
func BeforeUpdate(path string) (UpdateState, error) { return new(server).beforeUpdate(path) }

func (s *server) beforeUpdate(path string) (u UpdateState, err error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(1000)")
	if err != nil {
		return u, err
	}
	defer db.Close()
	l, err := readOSLock(db)
	if err == nil {
		err = db.QueryRow(`SELECT last, (SELECT count(*) FROM task_registry WHERE started_at IS NOT NULL AND ended_at IS NULL) FROM gen_counter`).Scan(&u.LastGen, &u.Tasks)
	}
	if err != nil {
		return u, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case l.op != "":
		u.Busy = l.why()
	case exists(s.importDir()):
		u.Busy = "an agentbox import isn't finished"
	}
	gen, _, err := booted()
	if err != nil {
		return u, err
	}
	n, _ := gens.GenNum(gen)
	u.Room, err = s.roomFor("an update", updateRoom, int64(n), 1)
	return u, err
}

// failedUpdate says which update of agentbox the box fell back from, "" once a later change of the OS was kept.
func (b *osBox) failedUpdate() string {
	recs, _ := filepath.Glob(filepath.Join(b.dir, "failed", "gen-*.json"))
	last := gens.LastGen(nil, recs)
	c, err := committedEntry()
	if err != nil {
		return ""
	}
	g, _, _ := gens.ParseEntry(c)
	if kept, _ := gens.GenNum(g); last <= kept {
		return ""
	}
	f, _ := b.failed(gens.Gen(last))
	if f == nil { // none, or one that can't be read
		return ""
	}
	to, ok := strings.CutPrefix(f.Plan, gens.UpdatePlan)
	if !ok {
		return ""
	}
	return "the update to agentbox " + to + " failed at " + f.At + ", and the release from before runs again, with its data"
}
