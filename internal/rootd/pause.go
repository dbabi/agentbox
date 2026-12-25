package rootd

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/rmtree"
)

// PauseAbsent is checkPause's answer when the agent's podman has no pause.pid yet.
const PauseAbsent = "absent"

// checkPause is the cheap check before every launch and attach (§4.2), and before an app's build (#748). Rootless podman keeps the agent's user
// namespace in a pause process named by <runDir>/<uid>/libpod/tmp/pause.pid. That process must live in the agent's
// user manager: one a task's podman makes lands in the task unit, and task.stop kills it. And podman 5.7 joins
// whatever process holds that PID, so a reused PID fails every podman call with "cannot set user namespace".
// It returns "" when pause.pid names a live process of the agent uid, in the agent's user namespace, in its user
// manager and outside any task or build unit; PauseAbsent with no pause.pid; otherwise why not, after removing the file.
// The agent owns <runDir>/<uid>, so every step is a no-follow open.
func checkPause(runDir, proc string, a Account) (string, error) {
	uid := strconv.Itoa(int(a.UID))
	dfd := -1
	for i, name := range []string{runDir, uid, "libpod", "tmp"} {
		at := unix.AT_FDCWD
		if i > 0 {
			at = dfd
		}
		fd, err := unix.Openat(at, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if dfd >= 0 {
			unix.Close(dfd)
		}
		if errors.Is(err, unix.ENOENT) {
			return PauseAbsent, nil
		}
		if err != nil {
			return "", fmt.Errorf("pause.pid: %s: %v", name, err)
		}
		dfd = fd
	}
	defer unix.Close(dfd)
	why, err := pauseWhy(dfd, proc, a)
	if errors.Is(err, unix.ENOENT) {
		return PauseAbsent, nil
	}
	if err != nil {
		return "", err
	}
	if why != "" {
		if err := unix.Unlinkat(dfd, "pause.pid", 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return "", fmt.Errorf("pause.pid: remove: %v", err)
		}
	}
	return why, nil
}

// podmanSetup is call, the podman call that makes user's pause process in its user manager when checkPause finds none
// live there: a task's or an attach session's (ensurePodman) and an app's (appPause). It fails while podman's state holds
// a container that died with the user manager. So the first failure, while nothing of the user is live, runs reset
// (podmanReset) and call once more. A failure that the reset doesn't cure is of another kind, and comes back as call
// first gave it. The caller holds what keeps the user's other starts out until its own unit runs.
func podmanSetup(user string, call func() error, live func() bool, reset func() error) error {
	first := call()
	if first == nil || live() {
		return first
	}
	log.Printf("%s: %v: its podman state goes, as at a reboot", user, first)
	if err := reset(); err != nil {
		return fmt.Errorf("%w; the reset of its podman state failed: %v", first, err)
	}
	if err := call(); err != nil {
		log.Printf("%s: its podman state is gone, and the call fails again: %v", user, err)
		return first
	}
	return nil
}

// userRun holds each user's runtime dir, <uid>. A var, for tests.
var userRun = "/run/user"

// podmanReset is a reboot for the podman of the user uid: with its user manager stopped, podman's runtime state goes,
// then start starts the manager. podman keeps in the user's store which containers run, and knows a boot by files in the
// runtime dir, which linger keeps mounted. A user manager that ended with its containers, by a SIGKILL or with a restart
// of rootd or the firewall, leaves a state that fails every podman call, podman system migrate too, until a reboot.
// agentMu: the account step's enable-linger would start the manager meanwhile. fenceMu: the quota fence must not come up
// before start ends, as systemd starts no user manager while it is up (quota.FenceAssert), and the user would have none
// until the thaw. With the fence up there is no reset: the user manager is frozen then, not broken.
func (s *server) podmanReset(uid int, start func() error) error {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	fenced := errors.New("the quota fence is up")
	if s.fenced.Load() { // it holds fenceMu until its rescan ends
		return fenced
	}
	s.fenceMu.Lock()
	defer s.fenceMu.Unlock()
	if s.fenced.Load() { // by the check that held fenceMu
		return fenced
	}
	if _, err := s.systemctl("stop", "user@"+strconv.Itoa(uid)+".service"); err != nil {
		return err
	}
	var err error
	for _, d := range []string{"libpod", "containers", "crun"} {
		err = errors.Join(err, rmtree.Remove(filepath.Join(userRun, strconv.Itoa(uid), d))) // it follows no link
	}
	return errors.Join(err, start()) // also after a dir that stays: the user keeps its manager
}

// agentReset is podmanReset for agent a (tasks.podmanReset). An agent that agent.remove retired while the caller waited
// for agentMu gets no user manager: its user is gone, and its user@ would stay failed.
func (s *server) agentReset(a Account) error {
	return s.podmanReset(int(a.UID), func() error {
		if now, err := s.tasks.cfg.Accounts.Lookup(a.Name); err != nil {
			return err
		} else if now.UID != a.UID { // a new agent has its name
			return accounts.ErrNotFound
		}
		_, err := s.systemctl("start", "user@"+strconv.Itoa(int(a.UID))+".service")
		return err
	})
}

func pauseWhy(dfd int, proc string, a Account) (string, error) {
	fd, err := unix.Openat(dfd, "pause.pid", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return "not_regular", nil
	}
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), "pause.pid")
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "not_regular", nil
	}
	b := make([]byte, 32)
	n, _ := f.Read(b)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	if err != nil || pid <= 1 {
		return "bad_pid", nil
	}
	var pf [3]string // status, uid_map, cgroup
	for i, name := range []string{"status", "uid_map", "cgroup"} {
		b, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), name))
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return "dead", nil
		}
		if err != nil { // the process may be live (EMFILE, ENOMEM): keep pause.pid, and fail the launch or attach (#222)
			return "", fmt.Errorf("pause.pid: %v", err)
		}
		pf[i] = string(b)
	}
	u := strconv.Itoa(int(a.UID))
	if !strings.Contains(pf[0], "\nUid:\t"+u+"\t"+u+"\t"+u+"\t"+u+"\n") {
		return "wrong_uid", nil
	}
	// uid 0 is the agent and 1-65536 its sub-id block (/etc/subuid): the namespace podman made, not one the agent did
	if strings.Join(strings.Fields(pf[1]), " ") != fmt.Sprintf("0 %d 1 1 %d %d", a.UID, a.SubID, accounts.SubSize) {
		return "wrong_userns", nil
	}
	mgr := "0::/user.slice/user-" + u + ".slice/user@" + u + ".service/"
	// a task's or an app build's unit (#748): its stop would kill the pause process
	if !strings.HasPrefix(pf[2], mgr) || strings.Contains(pf[2], "/agentbox-task-") || strings.Contains(pf[2], "/agentbox-build-") {
		return "outside_user_manager", nil
	}
	return "", nil
}
