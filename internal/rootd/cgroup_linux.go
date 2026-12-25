package rootd

import (
	"fmt"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// watchEvents sends on ev after each change of path, until stop, which gives the inotify instance back: root has only 128
// for the whole box, and no event says that a cgroup went (#934). With no instance left, or no path yet, ev stays silent.
func watchEvents(path string) (ev <-chan struct{}, stop func()) {
	ch := make(chan struct{}, 1)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return ch, func() {}
	}
	f := os.NewFile(uintptr(fd), "inotify") // nonblocking, so Close wakes a pending Read
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_MODIFY); err != nil {
		f.Close()
		return ch, func() {}
	}
	go func() {
		b := make([]byte, 4096)
		for {
			if _, err := f.Read(b); err != nil {
				return
			}
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}()
	return ch, func() { f.Close() }
}

// makeTaskDir is §2.1's per-task dir: mkdirat in the parent's dirfd, fchownat without following symlinks, then mode
// 2750, so the service's 0660 socket inherits the agent's group.
func makeTaskDir(path, owner string, gid uint32) error {
	uid, ok := lookupUID(owner)
	if !ok {
		return fmt.Errorf("no user %s", owner)
	}
	if uid > math.MaxInt32 || gid > math.MaxInt32 { // Fchownat takes ints; -1 there would mean "unchanged"
		return fmt.Errorf("uid %d or gid %d out of range", uid, gid)
	}
	dir, name := filepath.Split(path)
	pfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_PATH, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil {
		return err
	}
	if err := unix.Fchownat(pfd, name, int(uid), int(gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	fd, err := unix.Openat(pfd, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fchmod(fd, 0o2750)
}
