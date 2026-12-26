package rootd

import (
	"log"
	"path/filepath"
	"strconv"
	"time"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/task"
)

// sweepAside deletes what a removal of an agent's or an app's tree left aside (rmtree, §4.1), as it gave up or an earlier
// rootd ended, and what a removed agent's podman store still holds. It runs after READY=1 and hourly, once at a time: a
// large tree can take it hours, and no request waits for it. The dirs whose own sweep takes every name it doesn't know
// (the apt lists, the base pulls, the content store, the images') are not here.
func (s *server) sweepAside() {
	if !s.asideMu.TryLock() {
		return
	}
	defer s.asideMu.Unlock()
	if err := quota.Past(func() error { return nil }); err != nil { // an earlier rootd that ended in its own left it on
		log.Printf("quota override: %v", err)
	}
	dirs := []string{s.appRun(), gens.StateDir, s.bench.dir}
	for _, v := range task.Svcs {
		dirs = append(dirs, filepath.Dir(task.SockDir(v.Name, "")))
	}
	agents, err := accounts.List(s.db)
	if err != nil {
		log.Printf("aside sweep: %v", err)
	}
	for _, a := range agents {
		home := a.Archive() + "/agent/session-home"
		if a.Active {
			home = attach.AgentPaths(s.attachRoot(), a.Name, "").SessionHome
		}
		dirs = append(dirs, home, filepath.Join(userRun, strconv.Itoa(a.UID())))
	}
	apps, err := accounts.ListApps(s.db)
	if err != nil {
		log.Printf("aside sweep: %v", err)
	}
	for _, a := range apps {
		dirs = append(dirs, filepath.Join(s.appRun(), strconv.Itoa(a.M)), filepath.Join(userRun, strconv.Itoa(a.UID())))
	}
	rmtree.Sweep(dirs...)
	for _, a := range agents {
		if a.Active {
			continue
		}
		if err := a.EmptyStore(time.Hour); err != nil {
			log.Printf("aside sweep: %s: %v", a.User(), err)
		}
	}
}
