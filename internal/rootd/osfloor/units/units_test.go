package units

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

const (
	etcSys = "etc/systemd/system/"
	usrSys = "usr/lib/systemd/system/"
)

// box is the unit files of a box that these tests need, as Ubuntu 26.04 and gen-1 leave them: "path" is a unit file,
// "path -> to" a link.
var box = []string{
	usrSys + "ssh.service", usrSys + "ssh.socket", usrSys + "sshd.service -> ssh.service",
	etcSys + "sockets.target.wants/ssh.socket -> /usr/lib/systemd/system/ssh.socket",
	etcSys + "ssh.service.requires/ssh.socket -> /usr/lib/systemd/system/ssh.socket",
	usrSys + "systemd-resolved.service",
	etcSys + "dbus-org.freedesktop.resolve1.service -> /usr/lib/systemd/system/systemd-resolved.service",
	etcSys + "sysinit.target.wants/systemd-resolved.service -> /usr/lib/systemd/system/systemd-resolved.service",
	usrSys + "systemd-journald.service",
	usrSys + "sysinit.target.wants/systemd-journald.service -> ../systemd-journald.service",
	usrSys + "nftables.service", etcSys + "nftables.service -> /dev/null",
	usrSys + "debug-shell.service", etcSys + "debug-shell.service -> /dev/null",
	usrSys + "grub2-common.service", etcSys + "grub2-common.service -> /dev/null",
	etcSys + "multi-user.target.wants/grub2-common.service -> /usr/lib/systemd/system/grub2-common.service",
	etcSys + "snapd.seeded.service -> /dev/null",
	etcSys + "agentbox-rootd.service", etcSys + "multi-user.target.wants/agentbox-rootd.service -> ../agentbox-rootd.service",
	etcSys + "agentbox-health.timer", etcSys + "timers.target.wants/agentbox-health.timer -> ../agentbox-health.timer",
	etcSys + "agentbox-llm@.service", etcSys + "multi-user.target.wants/agentbox-llm@decide.service -> ../agentbox-llm@.service",
	usrSys + "getty@.service", usrSys + "autovt@.service -> getty@.service",
	etcSys + "getty.target.wants/getty@tty1.service -> /usr/lib/systemd/system/getty@.service",
	usrSys + "cron.service", etcSys + "multi-user.target.wants/cron.service -> /usr/lib/systemd/system/cron.service",
	"usr/lib/systemd/user/podman-auto-update.timer", "etc/systemd/user/podman-auto-update.timer -> /dev/null",
	"etc/systemd/user/podman-auto-update.service -> /dev/null",
}

// gen makes a generation of the entries es, each as in box or "path =" for an empty file, and returns its root. An entry
// for a path that an earlier one made replaces it, and "- path" removes it.
func gen(t testing.TB, es ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, e := range es {
		p, to, link := strings.Cut(e, " -> ")
		p, rm := strings.CutPrefix(p, "- ")
		p, empty := strings.CutSuffix(p, " =")
		p = filepath.Join(root, p)
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
		if rm {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch {
		case link:
			err = os.Symlink(to, p)
		case empty:
			err = os.WriteFile(p, nil, 0o644)
		default:
			err = os.WriteFile(p, []byte("[Service]\nExecStart=/bin/true\n"), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestState: a unit's own name, its mask and what enables it, as PID 1 reads them: a wants link enables the unit it is
// named for, wherever it points; an alias in /etc enables its unit; the first unit dir's entry of a name counts, for a
// unit file and for a wants link alike; and a link systemd skips is no entry.
func TestState(t *testing.T) {
	tr, err := Open(gen(t, append(slices.Clone(box),
		usrSys+"a.service", etcSys+"b.service -> a.service", // an alias in /etc
		"etc/systemd/system.control/v.service", etcSys+"v.service -> a.service", // one that another dir's unit file hides
		usrSys+"c.service", usrSys+"d.target.wants/c.service -> ../c.service", etcSys+"d.target.wants/c.service -> /dev/null", // the vendor's link masked
		usrSys+"e.service", etcSys+"d.target.wants/e.service -> /nowhere/x.service", // a dangling link: PID 1 takes its name
		usrSys+"f.service", etcSys+"d.target.wants/f.service", // a file, no link
		usrSys+"g.service", etcSys+"d.target.wants/g.service -> /opt/empty", "opt/empty =",
		usrSys+"h.service", etcSys+"bad!.wants/h.service -> ../h.service", etcSys+"d.target.wants.d/h.service -> ../h.service", // no wants dirs
		usrSys+"i.service", etcSys+"i.service =", // masked by an empty file
		etcSys+"j.service -> k.service", etcSys+"k.service -> j.service", // aliases that loop
		usrSys+"l@.service", etcSys+"m@.service -> l@.service", etcSys+"n@x.service -> l@.service", usrSys+"l@y.service",
		usrSys+"o.service", etcSys+"o.service -> /usr/lib/systemd/system/p.timer", // no alias: another type
		usrSys+"q.service", "usr/local/lib/systemd/system/r.target.upholds/q.service -> ../q.service",
		"opt/s.service", etcSys+"s.service -> /opt/s.service", etcSys+"t.target.wants/u.service -> s.service", usrSys+"u.service")...), SystemDirs)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{
		"ssh.service":  "disabled",
		"sshd.service": "an alias of ssh.service, disabled",
		"ssh.socket":   "enabled by sockets.target.wants/ssh.socket and ssh.service.requires/ssh.socket",
		"systemd-resolved.service": "enabled by dbus-org.freedesktop.resolve1.service and " +
			"sysinit.target.wants/systemd-resolved.service",
		"dbus-org.freedesktop.resolve1.service": "an alias of systemd-resolved.service, enabled by dbus-org.freedesktop.resolve1.service and " +
			"sysinit.target.wants/systemd-resolved.service",
		"systemd-journald.service": "enabled by its package",
		"grub2-common.service":     "masked", "nftables.service": "masked", "snapd.seeded.service": "masked", "tailscaled.service": "not there",
		"agentbox-health.timer": "enabled by timers.target.wants/agentbox-health.timer", "agentbox-llm@.service": "disabled",
		"agentbox-llm@decide.service": "enabled by multi-user.target.wants/agentbox-llm@decide.service", "agentbox-llm@task.service": "disabled",
		"autovt@tty2.service": "an alias of getty@tty2.service, disabled",
		"autovt@tty1.service": "an alias of getty@tty1.service, enabled by getty.target.wants/getty@tty1.service",
		"a.service":           "enabled by b.service", "c.service": "disabled", "e.service": "enabled by d.target.wants/e.service", "f.service": "disabled",
		"g.service": "disabled", "h.service": "disabled", "i.service": "masked", "j.service": "not there",
		"m@z.service": "an alias of l@z.service, disabled", "n@x.service": "an alias of l@x.service, enabled by n@x.service",
		"l@y.service": "disabled", "o.service": "disabled", "q.service": "enabled by its package", "s.service": "disabled",
		"u.service": "enabled by t.target.wants/u.service", "v.service": "disabled", "bad!.service": "not there", "ssh": "not there", "": "not there",
	} {
		if got, err := tr.State(n); err != nil || got != want {
			t.Errorf("State(%q) = %q, %v; want %q", n, got, err, want)
		}
	}
	if _, err := Open(filepath.Join(tr.Root, "missing"), SystemDirs); err == nil {
		t.Error("Open of a missing root passed")
	}
	if _, err := Open(filepath.Join(tr.Root, "opt/empty"), SystemDirs); err == nil {
		t.Error("Open of a file passed")
	}
}

// read is Read of the generation at root.
func read(t testing.TB, root string) map[string]string {
	t.Helper()
	m, err := Read(root)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestSame: a build may not change what a protected or masked unit is or what enables it, whichever way a maintainer
// script does it, and each difference names its unit. What an upgrade may do passes: a link of a package's own unit dir
// that moves, a link to a unit that stays masked, and any change of another unit.
func TestSame(t *testing.T) {
	base := read(t, gen(t, box...))
	ssh := "enabled by sockets.target.wants/ssh.socket and ssh.service.requires/ssh.socket"
	for name, c := range map[string]struct {
		edit []string
		want []string
	}{
		"nothing": {},
		"ssh.socket disabled": {[]string{"- " + etcSys + "sockets.target.wants/ssh.socket", "- " + etcSys + "ssh.service.requires/ssh.socket"},
			[]string{"ssh.socket was " + ssh + " and is now disabled"}},
		"ssh.socket moved to a target nothing starts": {[]string{"- " + etcSys + "sockets.target.wants/ssh.socket",
			etcSys + "rescue.target.wants/ssh.socket -> /usr/lib/systemd/system/ssh.socket"},
			[]string{"ssh.socket was " + ssh + " and is now enabled by rescue.target.wants/ssh.socket and ssh.service.requires/ssh.socket"}},
		"ssh.socket masked": {[]string{etcSys + "ssh.socket -> /dev/null"}, []string{"ssh.socket was " + ssh + " and is now masked"}},
		"grub2-common.service unmasked": {[]string{"- " + etcSys + "grub2-common.service"},
			[]string{"grub2-common.service was masked and is now enabled by multi-user.target.wants/grub2-common.service"}},
		"debug-shell.service unmasked and enabled": {[]string{"- " + etcSys + "debug-shell.service",
			etcSys + "sysinit.target.wants/debug-shell.service -> /usr/lib/systemd/system/debug-shell.service"},
			[]string{"debug-shell.service was masked and is now enabled by sysinit.target.wants/debug-shell.service"}},
		"snapd.seeded.service's mask gone with no unit file": {[]string{"- " + etcSys + "snapd.seeded.service"},
			[]string{"snapd.seeded.service was masked and is now not there"}},
		"nftables.service unmasked": {[]string{"- " + etcSys + "nftables.service"}, []string{"nftables.service was masked and is now disabled"}},
		"ssh.service enabled": {[]string{etcSys + "multi-user.target.wants/ssh.service -> /usr/lib/systemd/system/ssh.service"},
			[]string{"ssh.service was disabled and is now enabled by multi-user.target.wants/ssh.service"}},
		"ssh.service an alias of another unit": {[]string{usrSys + "evil.service", etcSys + "ssh.service -> /usr/lib/systemd/system/evil.service"},
			[]string{"ssh.service was disabled and is now an alias of evil.service, enabled by ssh.service"}},
		"resolved's D-Bus name gone": {[]string{"- " + etcSys + "dbus-org.freedesktop.resolve1.service"},
			[]string{"systemd-resolved.service was enabled by dbus-org.freedesktop.resolve1.service and sysinit.target.wants/systemd-resolved.service " +
				"and is now enabled by sysinit.target.wants/systemd-resolved.service"}},
		"journald's vendor link masked": {[]string{etcSys + "sysinit.target.wants/systemd-journald.service -> /dev/null"},
			[]string{"systemd-journald.service was enabled by its package and is now disabled"}},
		"tailscaled.service new": {[]string{usrSys + "tailscaled.service"},
			[]string{"tailscaled.service was not there and is now disabled"}},
		"an agentbox unit gone, one disabled, an instance disabled and one new": {[]string{"- " + etcSys + "agentbox-rootd.service",
			"- " + etcSys + "timers.target.wants/agentbox-health.timer", "- " + etcSys + "multi-user.target.wants/agentbox-llm@decide.service",
			usrSys + "agentbox-new.path"},
			[]string{"agentbox-health.timer was enabled by timers.target.wants/agentbox-health.timer and is now disabled",
				"agentbox-llm@decide.service was enabled by multi-user.target.wants/agentbox-llm@decide.service and is now not there",
				"agentbox-new.path was not there and is now disabled",
				"agentbox-rootd.service was enabled by multi-user.target.wants/agentbox-rootd.service and is now not there"}},
		"every user's podman-auto-update unmasked": {[]string{"- etc/systemd/user/podman-auto-update.timer"},
			[]string{"podman-auto-update.timer (every user's) was masked and is now disabled"}},
		"links a package moves": {[]string{"- " + usrSys + "sysinit.target.wants/systemd-journald.service",
			usrSys + "sockets.target.wants/systemd-journald.service -> ../systemd-journald.service"}, nil},
		"links to units that stay masked": {[]string{etcSys + "cloud-final.service.wants/snapd.seeded.service -> /usr/lib/systemd/system/snapd.seeded.service",
			usrSys + "snapd.seeded.service", "- " + etcSys + "multi-user.target.wants/grub2-common.service"}, nil},
		"other units": {[]string{"- " + etcSys + "multi-user.target.wants/cron.service", usrSys + "agent.service", usrSys + "x.service",
			etcSys + "x.service -> /dev/null", "- " + etcSys + "getty.target.wants/getty@tty1.service"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := Same(base, read(t, gen(t, append(slices.Clone(box), c.edit...)...)))
			if !slices.Equal(got, c.want) {
				t.Errorf("Same:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
	// the other way around: a mask the base lacks
	if got := Same(read(t, gen(t, append(slices.Clone(box), "- "+etcSys+"debug-shell.service")...)), base); !slices.Equal(got,
		[]string{"debug-shell.service was disabled and is now masked"}) {
		t.Errorf("a new mask: %q", got)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("Read of no generation passed")
	}
}

// TestSameButRelease: a build that installs another release may change the agentbox units, and mask what an older release did
// not mask. Everything that the release masks has to be masked afterwards, and every other unit has to be as it was (#1167).
func TestSameButRelease(t *testing.T) {
	var unmasked, masks []string
	for _, n := range ops.MaskedUnits {
		unmasked, masks = append(unmasked, "- "+etcSys+n), append(masks, etcSys+n+" -> /dev/null")
	}
	for _, n := range ops.MaskedUserUnits {
		unmasked, masks = append(unmasked, "- etc/systemd/user/"+n), append(masks, "etc/systemd/user/"+n+" -> /dev/null")
	}
	all := slices.Concat(box, masks)
	for name, c := range map[string]struct{ base, gen, want []string }{
		"nothing": {all, nil, nil},
		"the release's own units": {all, []string{"- " + etcSys + "agentbox-rootd.service", "- " + etcSys + "timers.target.wants/agentbox-health.timer",
			"- " + etcSys + "multi-user.target.wants/agentbox-llm@decide.service", usrSys + "agentbox-new.path"}, nil},
		"the release is the first to mask them": {slices.Concat(box, unmasked), masks, nil},
		"a mask gone":                           {all, []string{"- " + etcSys + "debug-shell.service"}, []string{"debug-shell.service is not masked"}},
		"masks that no generation had": {slices.Concat(all, []string{"- " + etcSys + "snapd.socket", "- etc/systemd/user/podman-auto-update.timer"}),
			[]string{"- " + etcSys + "snapd.socket", "- etc/systemd/user/podman-auto-update.timer"},
			[]string{"snapd.socket is not masked", "podman-auto-update.timer (every user's) is not masked"}},
		"another unit": {all, []string{etcSys + "ssh.socket -> /dev/null"},
			[]string{"ssh.socket was enabled by sockets.target.wants/ssh.socket and ssh.service.requires/ssh.socket and is now masked"}},
	} {
		t.Run(name, func(t *testing.T) {
			base, now := read(t, gen(t, c.base...)), read(t, gen(t, slices.Concat(c.base, c.gen)...))
			SameButRelease(base, now) // leaves both as they are
			got := SameButRelease(base, now)
			if !slices.Equal(got, c.want) {
				t.Errorf("SameButRelease:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}

// systemctlState is what systemctl --root says of n: masked, not-found, enabled, or disabled for a unit nothing enables.
func systemctlState(t *testing.T, root, n string) string {
	out, _ := exec.Command("systemctl", "--root="+root, "is-enabled", n).Output() // it fails for a disabled unit
	switch s := strings.TrimSpace(string(out)); s {
	case "static", "indirect":
		return "disabled"
	case "":
		return "not-found"
	default:
		return s
	}
}

// TestStateAsSystemctl: State agrees with systemctl --root is-enabled on every unit of the box above, where the host has
// systemctl. systemctl counts no link outside /etc that a unit's own [Install] doesn't make, so its package's links are
// not compared, and it calls an alias an alias.
func TestStateAsSystemctl(t *testing.T) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("systemctl not installed")
	}
	root := gen(t, box...)
	tr, err := Open(root, SystemDirs)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.scan(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(tr.names)
	n := 0
	for _, u := range slices.Compact(tr.names) {
		s, err := tr.State(u)
		if err != nil {
			t.Fatal(err)
		}
		got, _, _ := strings.Cut(s, " by ")
		if s == "enabled by "+byPackage {
			continue
		}
		if strings.HasPrefix(s, "an alias of ") {
			got = "alias"
		}
		if want := systemctlState(t, root, u); got != want {
			t.Errorf("%s: State %q, systemctl is-enabled %q", u, s, want)
		}
		n++
	}
	if n < 15 {
		t.Errorf("compared %d units", n)
	}
}

// unitStateSeeds are FuzzUnitState's seeds: a generation, one entry a line, as in gen.
var unitStateSeeds = []string{
	strings.Join(box, "\n"),
	etcSys + "ssh.socket -> /dev/null\n" + usrSys + "ssh.socket\n" + etcSys + "sockets.target.wants/ssh.socket -> x",
	etcSys + "ssh.service -> sshd.service\n" + etcSys + "sshd.service -> ssh.service",
	etcSys + "ssh.service -> ../../../../../../../../etc/passwd",
	etcSys + "agentbox@.service -> agentbox-x@.service\n" + etcSys + "a.target.wants/agentbox@b.service -> /dev/null",
	"etc/systemd -> /etc/systemd\n",
	"etc/systemd/system -> /usr/lib/systemd/system\n" + usrSys + "nftables.service =",
	etcSys + "x.wants/agentbox\x01.service -> y\n" + etcSys + ".wants/agentbox.service -> y\n" + etcSys + "@.service -> z@.service",
	etcSys + "a.target.wants -> b.target.wants\n" + etcSys + "b.target.wants -> a.target.wants",
	etcSys + "ssh.service -> /" + strings.Repeat("x", 300) + "\n" + etcSys + "a.target.wants/ssh.socket -> " + strings.Repeat("x", 300) + "\n" + usrSys + "ssh.socket",
	"",
}

func FuzzUnitState(f *testing.F) {
	for _, s := range unitStateSeeds {
		f.Add(s)
	}
	f.Fuzz(checkUnitState)
}

// checkUnitState is FuzzUnitState's body: whatever a generation's unit dirs hold, reading them doesn't fail and gives
// every whole name's state, and each name and state is one line of printable ASCII, since they go in the build's ALERT.
func checkUnitState(t *testing.T, spec string) {
	t.Helper()
	root := t.TempDir()
	links := map[string]string{} // made last, so that no file is written through one
	for _, l := range strings.Split(spec, "\n") {
		p, to, link := strings.Cut(l, " -> ")
		p, empty := strings.CutSuffix(p, " =")
		p = filepath.Join(root, filepath.Join("/", p))
		if os.MkdirAll(filepath.Dir(p), 0o755) != nil {
			continue
		}
		body := "x"
		if empty {
			body = ""
		}
		if link {
			links[p] = to
		} else {
			os.WriteFile(p, []byte(body), 0o600)
		}
	}
	for p, to := range links {
		os.Symlink(to, p)
	}
	m, err := Read(root)
	if err != nil {
		t.Fatalf("Read(%q): %v", spec, err)
	}
	for n, s := range m {
		if s == "" || strings.ContainsFunc(n+s, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Fatalf("Read(%q): %q is %q", spec, n, s)
		}
	}
	for _, n := range slices.Concat(ops.ProtectedUnits, ops.MaskedUnits) {
		if m[n] == "" && !strings.HasSuffix(n, "*") {
			t.Fatalf("Read(%q): no %s", spec, n)
		}
	}
}
