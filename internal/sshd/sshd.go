// Package sshd keeps SSH agent forwarding to the box off (ARCHITECTURE.md §5.4: the approval key stays on the
// laptop). agentbox-reconcile writes the drop-in at every boot, so older boxes and trial generations get it too, then
// checks what sshd will run with before it reloads sshd.
package sshd

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"agentbox/internal/rootd/gens"
)

// DropIn is the sshd_config.d file reconcile owns. Ubuntu's sshd_config includes sshd_config.d/*.conf first, and
// sshd keeps the first value it reads, so a file that sorts before it can still turn forwarding back on: the checks
// in Reconcile catch that.
const DropIn = "/etc/ssh/sshd_config.d/50-agentbox.conf"

const dropIn = "# Written by agentbox-reconcile (ARCHITECTURE.md §5.4); local edits are replaced at the next boot.\n" +
	"AllowAgentForwarding no\n"

// defaultSSH is the EnvironmentFile= of Ubuntu's ssh.service, which runs sshd -D $SSHD_OPTS.
const defaultSSH = "/etc/default/ssh"

// Reconcile writes DropIn under root ("/" on the box), root:root 0644, atomically. With no sshd installed it stops
// there. Otherwise it creates /run/sshd (sshd -t fails without it) and runs sshd -t. It requires AllowAgentForwarding
// no from sshd -T, and from sshd -T -C for each member of agentbox-admin, and refuses a Match block in any file sshd
// reads that sets it to anything but no, and an /etc/default/ssh that could set SSHD_OPTS to anything but empty.
// Only then does it run systemctl try-reload-or-restart ssh.service. Any failure returns before the reload, so sshd
// keeps the config it runs with.
func Reconcile(root string) error {
	p := filepath.Join(root, DropIn)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	// a new file, made by root (reconcile's uid), renamed over the old one: root:root whoever owned that
	if err := gens.WriteAtomic(p, []byte(dropIn), 0o644); err != nil {
		return fmt.Errorf("%s: %v", DropIn, err)
	}
	sshd := filepath.Join(root, "usr/sbin/sshd")
	if _, err := os.Stat(sshd); errors.Is(err, fs.ErrNotExist) {
		return nil // no openssh-server: sshd reads the file once it is installed
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(root, "run/sshd"), 0o755); err != nil {
		return err
	}
	if _, err := run(sshd, "-t"); err != nil {
		return err
	}
	admins, err := members(filepath.Join(root, "etc/group"), "agentbox-admin")
	if err != nil {
		return err
	}
	// sshd -T applies a Match block only for the connection -C names: each admin's login over ssh
	checks := [][]string{{"-T"}}
	for _, a := range admins {
		checks = append(checks, []string{"-T", "-C", "user=" + a + ",host=localhost,addr=127.0.0.1"})
	}
	for _, args := range checks {
		out, err := run(sshd, args...)
		if err != nil {
			return err
		}
		if v := value(out, "allowagentforwarding"); !strings.EqualFold(v, "no") {
			return fmt.Errorf("sshd %s gives AllowAgentForwarding %q, want no: a file in %s that sorts before %s, or a "+
				"Match block, turns agent forwarding on", strings.Join(args, " "), v, filepath.Dir(DropIn), filepath.Base(DropIn))
		}
	}
	if err := scan(root, filepath.Join(root, "etc/ssh/sshd_config"), false, 0); err != nil {
		return err
	}
	if err := opts(filepath.Join(root, defaultSSH)); err != nil {
		return err
	}
	_, err = run(filepath.Join(root, "usr/bin/systemctl"), "try-reload-or-restart", "ssh.service")
	return err
}

// opts refuses file if it could set SSHD_OPTS to anything but empty. ssh.service puts SSHD_OPTS on sshd's command
// line, where -o overrides every config file and -f names another one, so none of the checks above sees what it sets.
// A file in sshd_config.d takes any setting -o can, so the box needs none. systemd reads the file (env-file.c) with a
// line ending at CR as well as LF, and takes a name only from the start of a line that is not a comment: so a line
// that names SSHD_OPTS must be SSHD_OPTS= alone, or with "" or a pair of single quotes, and only a comment line is
// skipped. That refuses some files systemd would read as empty, never one it would not.
func opts(file string) error {
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // the - of EnvironmentFile=-: systemd skips a missing file
	} else if err != nil {
		return err
	}
	for i, l := range strings.Split(string(b), "\n") {
		for _, l := range strings.Split(l, "\r") {
			l = strings.Trim(l, " \t") // systemd's whitespace; a \v or \f starts a word
			if l == "" || l[0] == '#' || l[0] == ';' || !strings.Contains(l, "SSHD_OPTS") {
				continue
			}
			if l != "SSHD_OPTS=" && l != `SSHD_OPTS=""` && l != "SSHD_OPTS=''" {
				return fmt.Errorf("%s line %d: SSHD_OPTS must be empty (SSHD_OPTS=): ssh.service puts it on sshd's command "+
					"line, which overrides every config file; set sshd options in %s instead, and restart ssh.service, "+
					"since a reload keeps sshd's command line", file, i+1, filepath.Dir(DropIn))
			}
		}
	}
	return nil
}

func run(name string, args ...string) (string, error) {
	var stderr bytes.Buffer
	c := exec.Command(name, args...)
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return string(out), nil
}

// value is keyword's value in sshd -T output, or "" if no line names it. sshd prints each keyword once; OpenSSH 10
// prints them as the man page spells them, older releases in lowercase.
func value(out, keyword string) string {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.EqualFold(f[0], keyword) {
			return f[1]
		}
	}
	return ""
}

// members lists group g's members in the group file, as usermod -a -G writes them.
func members(file, g string) ([]string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 4 && f[0] == g {
			if f[3] == "" {
				return nil, nil
			}
			return strings.Split(f[3], ","), nil
		}
	}
	return nil, fmt.Errorf("%s: no group %s", file, g)
}

// scan refuses an AllowAgentForwarding other than no inside a Match block, in path or any file it includes, read as
// sshd reads them (servconf.c): keywords are case-blind and may end in "="; Include takes globs, relative to
// /etc/ssh, read in lexical order; a Match in an included file ends with that file, and a file included inside a
// Match block is inside it. A Match block applies only to the connections it matches, so sshd -T can't show them all.
func scan(root, path string, inMatch bool, depth int) error {
	if depth > 16 { // sshd's own limit, SERVCONF_MAX_DEPTH
		return fmt.Errorf("%s: Include nested more than 16 deep", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, l := range strings.Split(string(b), "\n") {
		// quotes may wrap a keyword or a value: dropping them all only joins words that sshd -t refuses anyway
		f := strings.FieldsFunc(strings.NewReplacer(`"`, "", "'", "").Replace(l), func(r rune) bool { return r == '=' || unicode.IsSpace(r) })
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "match":
			inMatch = true
		case "allowagentforwarding":
			if inMatch && (len(f) < 2 || !strings.EqualFold(f[1], "no")) {
				return fmt.Errorf("%s line %d: a Match block sets AllowAgentForwarding, to something but no: agent "+
					"forwarding to the box stays off", path, i+1)
			}
		case "include":
			args, ok := includeArgs(l)
			if !ok {
				return fmt.Errorf("%s line %d: an Include with quotes, backslashes, a ~ path or other than printable ASCII, "+
					"which this check does not read", path, i+1)
			}
			for _, pat := range args {
				if strings.HasPrefix(pat, "#") {
					break
				}
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				names, err := filepath.Glob(filepath.Join(root, pat))
				if err != nil {
					return fmt.Errorf("%s line %d: %v", path, i+1, err)
				}
				for _, n := range names {
					if err := scan(root, n, inMatch, depth+1); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// includeArgs splits an Include line as sshd does (strdelim, then argv_split), for a line of printable ASCII with no
// quote, backslash or ~ path, the only kind it reads: ok is false for any other.
func includeArgs(line string) (args []string, ok bool) {
	line = strings.TrimRight(line, " \t\r")
	for _, r := range line {
		if r != '\t' && (r < ' ' || r > '~') || strings.ContainsRune(`"'\`, r) {
			return nil, false
		}
	}
	s := strings.TrimLeft(line, " \t")[len("include"):] // the keyword, in any case
	args = strings.Fields(strings.TrimPrefix(strings.TrimLeft(s, " \t"), "="))
	for _, a := range args {
		if strings.HasPrefix(a, "~") {
			return nil, false
		}
	}
	return args, true
}
