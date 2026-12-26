package rootd

import (
	"log"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"agentbox/internal/rootd/quota"
)

// superOff is where the first super block of every btrfs is, and pageLen what btrfs writes of it.
const superOff, pageLen = 64 << 10, 4096

// holdSuper keeps the page of the disk's first super block in memory while rootd runs (§4.1, #936). Each fsync writes
// that page. If it isn't cached, the kernel makes a new one and charges it to the process that syncs. At that process's
// memory limit this can fail, and then the whole disk is read-only until the next boot. A thaw of the disk drops the
// page all the same, so rootd's timer calls this again.
func (s *server) holdSuper() {
	err := error(nil)
	if s.super == nil {
		s.super, err = mapSuper()
	}
	if err == nil {
		err = os.NewSyscallError("mlock", unix.Mlock(s.super))
	}
	if err != nil {
		log.Printf("the disk's super block is not held in memory: %v; a process killed at its memory limit can leave the disk read-only (§4.1)", err)
	}
}

func mapSuper() ([]byte, error) {
	dev, err := quota.Run("findmnt", "-n", "-v", "-o", "SOURCE", "/")
	if err != nil {
		return nil, err
	}
	return mapPage(strings.TrimSpace(string(dev)), superOff)
}

// mapPage maps the page of file at off for as long as this process runs.
func mapPage(file string, off int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m, err := unix.Mmap(int(f.Fd()), off, pageLen, unix.PROT_READ, unix.MAP_SHARED)
	return m, os.NewSyscallError("mmap", err)
}
