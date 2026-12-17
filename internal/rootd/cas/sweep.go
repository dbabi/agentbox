package cas

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

// Collect deletes every object no holder keeps (§5.2 CAS cleanup): rootd runs it after each 30 s expiry tick, whose
// final moves drop their rows' refs. Each row goes before its object, under putMu, so a Put of the same object waits,
// and a crash leaves an orphan for the sweep, never a row with no object. It returns how many it deleted.
func (s *Store) Collect() (int, error) {
	type key struct{ kind, digest string }
	rows, err := s.DB.Query(`SELECT kind, digest FROM cas c WHERE NOT EXISTS (SELECT 1 FROM cas_refs r WHERE r.kind = c.kind AND r.digest = c.digest)`)
	if err != nil {
		return 0, err
	}
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.kind, &k.digest); err != nil {
			rows.Close()
			return 0, err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, k := range keys {
		if err := s.collect(Kind(k.kind), k.digest); err != nil {
			errs = append(errs, err)
		} else {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// collect deletes kind's object digest if no holder keeps it now.
func (s *Store) collect(kind Kind, digest string) error {
	s.putMu.Lock()
	defer s.putMu.Unlock()
	res, err := s.DB.Exec(`DELETE FROM cas WHERE kind=:k AND digest=:d AND NOT EXISTS (SELECT 1 FROM cas_refs WHERE kind=:k AND digest=:d)`,
		sql.Named("k", kind), sql.Named("d", digest))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // a holder came since the read
	}
	return removeTree(s.Path(kind, digest))
}

// Sweep drops what nothing live accounts for (§5.2 CAS cleanup): rootd runs it before it listens and hourly. It drops
// the refs and reservations of a pnd_ holder that names no open row (a binding a crash cut, or a row that ended before
// this release); a row whose object is missing (a Put a crash cut after its row), with its refs; an object on disk
// that no row names; and each staging leftover. Then it collects. It spares untracked plan dirs in debs/: the root
// CLI's os plan writes them there until #739 moves them out. A live ticket's holder and staging dir are spared too.
func (s *Store) Sweep() error {
	errs := []error{s.dropDangling()}
	for _, k := range []Kind{Ctx, Debs, File} {
		errs = append(errs, s.sweepKind(k))
	}
	errs = append(errs, s.sweepStage())
	if _, err := s.Collect(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// dropDangling drops dangling pnd_ refs and reservations in one transaction, which reads the live set after it began:
// a ticket admitted later writes its rows only once this one ends, and one admitted before is live (Admit).
func (s *Store) dropDangling() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	live := s.liveSet()
	rows, err := tx.Query(`SELECT holder FROM cas_refs UNION SELECT holder FROM cas_reservations`)
	if err != nil {
		return err
	}
	var holders []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		holders = append(holders, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	dropped := 0
	for _, h := range holders {
		if live[h] || len(h) < 4 || h[:4] != "pnd_" {
			continue // a live ticket's, or a later owner's: an app's holders are its own
		}
		var open int
		if err := tx.QueryRow(`SELECT count(*) FROM pending WHERE id=? AND state IN ('pending','approved','executing','indeterminate')`, h).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			continue
		}
		for _, q := range []string{`DELETE FROM cas_refs WHERE holder=?`, `DELETE FROM cas_reservations WHERE holder=?`} {
			if _, err := tx.Exec(q, h); err != nil {
				return err
			}
		}
		dropped++
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if dropped > 0 {
		log.Printf("cas sweep: dropped the refs and reservations of %d pending ids with no open row", dropped)
	}
	return nil
}

// sweepKind drops kind's rows whose object is missing, then, outside debs/, each object no row names. Each check and
// delete holds putMu, so no Put is between its row and its rename.
func (s *Store) sweepKind(kind Kind) error {
	rows, err := s.DB.Query(`SELECT digest FROM cas WHERE kind=?`, kind)
	if err != nil {
		return err
	}
	var digests []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return err
		}
		digests = append(digests, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, d := range digests {
		errs = append(errs, s.dropMissing(kind, d))
	}
	if kind == Debs {
		return errors.Join(errs...) // untracked plan dirs stay until #739
	}
	ents, err := os.ReadDir(filepath.Join(s.dir(), kind.dir()))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, e := range ents {
		errs = append(errs, s.dropOrphan(kind, e.Name()))
	}
	return errors.Join(errs...)
}

// dropMissing drops kind's row digest and its refs when its object is missing.
func (s *Store) dropMissing(kind Kind, digest string) error {
	s.putMu.Lock()
	defer s.putMu.Unlock()
	if _, err := os.Lstat(s.Path(kind, digest)); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM cas_refs WHERE kind=? AND digest=?`, `DELETE FROM cas WHERE kind=? AND digest=?`} {
		if _, err := tx.Exec(q, kind, digest); err != nil {
			return err
		}
	}
	log.Printf("cas sweep: %s object %s has a row but no object (a store a crash cut): dropped", kind, digest)
	return tx.Commit()
}

// dropOrphan removes cas/<kind dir>/name when no row names it.
func (s *Store) dropOrphan(kind Kind, name string) error {
	s.putMu.Lock()
	defer s.putMu.Unlock()
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM cas WHERE kind=? AND digest=?`, kind, name).Scan(&n); err != nil || n > 0 {
		return err
	}
	log.Printf("cas sweep: %s/%s has no row: removed", kind.dir(), name)
	return removeTree(filepath.Join(s.dir(), kind.dir(), name))
}

// sweepStage removes each entry of cas/.stage that no live ticket or pin holds. It lists first and reads the live set
// after: a staging dir is live before it exists (stageFor).
func (s *Store) sweepStage() error {
	ents, err := os.ReadDir(filepath.Join(s.dir(), stageDir))
	if err != nil {
		return err
	}
	live := s.liveSet()
	var errs []error
	for _, e := range ents {
		if live[e.Name()] {
			continue
		}
		if err := removeTree(s.stagePath(e.Name())); err != nil {
			errs = append(errs, fmt.Errorf("cas: staging %s: %v", e.Name(), err))
		} else {
			log.Printf("cas sweep: removed the staging leftover %s", e.Name())
		}
	}
	return errors.Join(errs...)
}
