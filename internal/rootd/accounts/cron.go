package accounts

import (
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"

	"agentbox/internal/rootd/gens"
)

// cronAllow is /etc/cron.allow and /etc/at.allow. crontab and at look for a line that is the user's name, so they skip
// the comment.
const cronAllow = `# Written by agentbox at every boot (#917). Only root can use crontab and at here: the job of any other user would run
# outside that user's slice, its limits and the quota fence. Use "sudo crontab -e", or a file in /etc/cron.d, which can
# name the user a job runs as.
root
`

// ensureCron leaves cron, and at if a signed install brings it, to root (#917). Their daemons run each job in their own
// unit: outside its user's slice, whose limits and quota fence hold for all else that an agent's or an app's user starts.
func ensureCron() error {
	for _, p := range []string{"/etc/cron.allow", "/etc/at.allow"} {
		if _, err := gens.WriteIfChanged(p, cronAllow, 0o644); err != nil {
			return err
		}
	}
	return removeCrontabs("/var/spool/cron/crontabs", UIDBase, UIDEnd)
}

// removeCrontabs removes the crontabs in spool that belong to a uid in [lo, hi): crontab alone reads cron.allow, so cron
// would go on running them. The start of each goes to the journal, as it can be the trace of a process that got out of
// its container.
func removeCrontabs(spool string, lo, hi int) error {
	ents, err := os.ReadDir(spool)
	if err != nil && !errors.Is(err, os.ErrNotExist) { // no dir: no cron
		return err
	}
	for _, e := range ents {
		fi, err := e.Info()
		if errors.Is(err, os.ErrNotExist) { // a temp file of a crontab that ran just now
			continue
		}
		if err != nil {
			return err
		}
		uid := statUID(fi)
		if uid < lo || uid >= hi || !fi.Mode().IsRegular() { // cron runs nothing but a regular file
			continue
		}
		p := filepath.Join(spool, e.Name())
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(f, 1000))
		f.Close()
		if err := os.Remove(p); err != nil {
			return err
		}
		log.Printf("removed %s, a crontab of uid %d, whose jobs ran outside that user's slice (#917): %q", p, uid, b)
	}
	return nil
}
