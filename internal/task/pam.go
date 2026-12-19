package task

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/rootd/gens"
)

// PAMLogin is /etc/pam.d/login: each task launch opens one PAM login session for the agent (the -M ag-<name>@ bridge).
const PAMLogin = "/etc/pam.d/login"

// skipMark is the skip line's test: every agent and app uid, the band 70001-71999 (§4.1, #746). An app's user manager
// opens a login session through the -M app-<M>@ bridge too, so the line names the uids, not the ag-* names.
const skipMark = "pam_succeed_if.so quiet uid >= 70001 uid <= 71999"

// oldMarks are the tests earlier releases wrote: SkipMotd drops their lines, so the box keeps one skip line.
var oldMarks = []string{"pam_succeed_if.so quiet user =~ ag-*"}

var motdLine = regexp.MustCompile(`^session\s+\S+\s+pam_motd\.so(\s|$)`)

// SkipMotd returns login with the agent and app line right before its adjacent pam_motd lines (Appendix C), so a task
// launch or an app's user manager never runs /etc/update-motd.d/* while humans still get motd. It drops any earlier
// copy of the line, or of an earlier release's, first, so a rerun changes nothing, and the skip count is the number of
// adjacent pam_motd lines. With no pam_motd line left, the old line goes too: its jump would skip the session modules
// after it.
func SkipMotd(login string) (string, error) {
	var keep []string
	for _, l := range strings.Split(login, "\n") {
		if !strings.Contains(l, skipMark) && !slices.ContainsFunc(oldMarks, func(m string) bool { return strings.Contains(l, m) }) {
			keep = append(keep, l)
		}
	}
	at, n := -1, 0
	for i, l := range keep {
		if motdLine.MatchString(l) {
			if at < 0 {
				at = i
			} else if i != at+n {
				return "", fmt.Errorf("the pam_motd lines are not adjacent")
			}
			n++
		}
	}
	if at < 0 {
		return strings.Join(keep, "\n"), nil // no motd for anyone: nothing to skip
	}
	line := fmt.Sprintf("session [success=%d default=ignore] %s", n, skipMark)
	out := append(append(append([]string{}, keep[:at]...), line), keep[at:]...)
	return strings.Join(out, "\n"), nil
}

// EnsureSkipMotd applies SkipMotd to path; reconcile runs it at every boot, since dpkg keeps the local version.
func EnsureSkipMotd(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	out, err := SkipMotd(string(b))
	if err != nil || out == string(b) {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return gens.WriteAtomic(path, []byte(out), fi.Mode().Perm()) // a power cut must not leave an empty login stack
}
