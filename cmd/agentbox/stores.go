package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"

	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/rootd/quota"
)

// ownStores gives each subvolume that one service alone reads and writes to that service's user, mode 0700: git/ to
// agentbox-git, and state/ and memory/, agentboxd's databases, to agentbox (#950). quota.Ensure made them root's, and only
// there: a tmpfiles.d line could leave a plain directory, which it refuses.
func ownStores() error {
	state, memory := quota.Agentbox+"/state", quota.Agentbox+"/memory"
	for _, s := range []struct{ dir, user string }{{git.Root, "agentbox-git"}, {state, "agentbox"}, {memory, "agentbox"}} {
		if err := ownStore(s.dir, s.user); err != nil {
			return fmt.Errorf("%s: %v", s.dir, err)
		}
	}
	return noCow(memory)
}

func ownStore(dir, user string) error {
	uid, gid, err := uidOf(user)
	if err != nil {
		return fmt.Errorf("no %s user (sysusers.d/agentbox.conf): %v", user, err)
	}
	if uid > math.MaxInt32 || gid > math.MaxInt32 { // Lchown takes ints, and -1 there means "unchanged"
		return fmt.Errorf("%s's uid %d or gid %d is out of range", user, uid, gid)
	}
	if err := os.Lchown(dir, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// noCow sets the flag of chattr +C on dir while it is empty, and reads it back: btrfs then writes each file made in it in
// place (ARCHITECTURE.md §8). The flag changes nothing for a file that is there already, so with one in dir a missing flag
// is only logged.
func noCow(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	v, err := audit.GetFlags(f)
	if err == nil && v&audit.FlagNoCow == 0 {
		if names, _ := f.Readdirnames(1); len(names) > 0 {
			log.Printf("%s lacks the flag of chattr +C, and has files already: btrfs copies what is written in them", dir)
			return nil
		}
		if err = audit.AddFlags(f, audit.FlagNoCow); err == nil {
			v, err = audit.GetFlags(f)
		}
		if err == nil && v&audit.FlagNoCow == 0 {
			err = errors.New("the flag reads back unset")
		}
	}
	if err != nil {
		return fmt.Errorf("%s: chattr +C: %v", dir, err)
	}
	return nil
}
