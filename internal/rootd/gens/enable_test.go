package gens

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// l is a shell function that makes a link in etc/systemd/system as systemctl does, with its dir.
const l = `l() { mkdir -p "$(dirname "$1")"; ln -s "/usr/lib/systemd/system/$2" "$1"; }
`

// units puts unit files and the links of has, a shell line, in the generation at root, and on the box a systemctl that runs
// does there.
func (b *box) units(root, has, does string) {
	b.t.Helper()
	for _, u := range []string{"a", "c", "cron", "ssh", "getty@"} {
		b.write(filepath.Join(root, "usr/lib/systemd/system", u+".service"), "[Unit]\n")
	}
	dir := filepath.Join(root, "etc/systemd/system")
	os.MkdirAll(dir, 0o755)
	if _, err := run("sh", "-c", "set -e; cd '"+dir+"'; "+l+"l sshd.service ssh.service; for u in cron ssh; do l multi-user.target.wants/$u.service $u.service; done; "+has); err != nil {
		b.t.Fatal(err)
	}
	b.write(filepath.Join(b.dir, "bin/systemctl"), `#!/bin/sh
echo "systemctl${SYSTEMCTL_SKIP_SYSV:+ nosysv} $*" >> "$BOX/calls"
cd "${1#--root=}/etc/systemd/system" || exit
`+l+does+"\n")
	os.Chmod(filepath.Join(b.dir, "bin/systemctl"), 0o755)
}

// TestChangeUnit: enabling or disabling a unit in a build may change that unit's own links and nothing else (#743): a unit
// that its file names in Also=, an alias that is another unit's name and a dependency of a protected unit fail the build.
func TestChangeUnit(t *testing.T) {
	const wants = "l multi-user.target.wants/a.service a.service"
	for _, tc := range []struct{ name, has, does, want string }{
		{"WantedBy=", "", wants, ""},
		{"RequiredBy= and UpheldBy=", "", "l x.target.requires/a.service a.service; l x.service.upholds/a.service a.service", ""},
		{"Alias= of a free name", "", wants + "; l b.service a.service", ""},
		{"disabled, with its alias", "l b.service a.service; l x.target.wants/b.service a.service; " + wants, "rm -r b.service x.target.wants multi-user.target.wants/a.service", ""},

		{"Also=", "", wants + "; l multi-user.target.wants/c.service c.service", `["multi-user.target.wants/c.service"]`},
		{"disabled, with Also=", wants, "rm multi-user.target.wants/a.service multi-user.target.wants/cron.service", `["multi-user.target.wants/cron.service"]`},
		{"Alias= of a protected unit", "", wants + "; l ssh.service a.service", `["ssh.service"]`},
		{"Alias= of a protected unit's alias", "", "rm sshd.service; l sshd.service a.service", `["sshd.service"]`},
		{"Alias= of another unit", "", "l cron.service a.service", `["cron.service"]`},
		{"Alias= of another template's instance", "", "l getty@tty1.service a.service", `["getty@tty1.service"]`},
		{"WantedBy= a protected unit", "", "l ssh.service.wants/a.service a.service", `["ssh.service.wants/a.service"]`},
		{"RequiredBy= a protected unit's alias", "", "l sshd.service.requires/a.service a.service", `["sshd.service.requires/a.service"]`},
		{"WantedBy= agentbox", "", "l agentbox.target.wants/a.service a.service", `["agentbox.target.wants/a.service"]`},
		{"disabled, linked from elsewhere", "ln -s /opt/a.service a.service; " + wants, "rm a.service multi-user.target.wants/a.service", `["a.service"]`},
		{"a link in no dependency dir", "", "l a.service.d/a.service a.service; l x/y.wants/a.service a.service", `["a.service.d/a.service" "x/y.wants/a.service"]`},
		{"nothing", "", ":", "changes nothing"},
		{"a systemctl that fails", "", wants + "; echo 'no such unit' >&2; exit 1", "no such unit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			root := filepath.Join(b.top, "@gen-3")
			b.units(root, tc.has, tc.does)
			err := changeUnit(root, "enable", "a.service")
			if (err == nil) != (tc.want == "") || err != nil && !strings.HasSuffix(err.Error(), tc.want) {
				t.Errorf("%v, want %q", err, tc.want)
			}
			if c := b.calls(); !slices.Equal(c, []string{"systemctl_nosysv_--root=" + root + "_enable_--_a.service"}) {
				t.Errorf("ran %q", c)
			}
		})
	}
	if err := changeUnit(filepath.Join(t.TempDir(), "gone"), "enable", "a.service"); err == nil {
		t.Error("a root that is gone")
	}
}

// TestBuildUnit: a unit's build runs a package build's steps with systemctl in place of apt (#743): it clones the running
// generation, changes the links there alone, and leaves the reboot to the arm. A unit that reaches another one is gone
// before that, as is one whose new name the unit check refuses.
func TestBuildUnit(t *testing.T) {
	for _, tc := range []struct{ name, does, want string }{
		{"enable", "l multi-user.target.wants/a.service a.service", ""},
		{"Also=", "l multi-user.target.wants/a.service a.service; l multi-user.target.wants/c.service c.service", "multi-user.target.wants/c.service"},
		{"Alias=ssh.service", "l ssh.service a.service", "ssh.service"},
		{"Alias= with a protected prefix", "l agentbox-x.service a.service", "unit check: agentbox-x.service was not there and is now an alias of a.service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			alerts := 0
			Alert = func(_, _, _ string) { alerts++ }
			bound := UnitBound{Unit: "a.service", BaseGen: 2, BaseDpkg: b.buildable("none")}
			b.units(filepath.Join(b.top, "@gen-2"), "", tc.does)
			got, err := Build(bound.Job("gen-4", "enable"), b.top)
			c := b.calls()
			if c = c[max(0, slices.Index(c, "snapshot_@gen-4")):]; len(c) < 2 || c[1] != "systemctl_nosysv_--root="+filepath.Join(b.top, "@gen-4")+"_enable_--_a.service" || tc.want == "" && len(c) > 2 || slices.Contains(c, "nspawn") {
				t.Errorf("the build ran %q", c)
			}
			if _, err := os.Lstat(filepath.Join(b.top, "@gen-2/etc/systemd/system/multi-user.target.wants/a.service")); err == nil {
				t.Error("the running generation changed")
			}
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || b.has("gen-4") || alerts != 1 {
					t.Errorf("%v, want %q; gen-4 there %v, %d alerts", err, tc.want, b.has("gen-4"), alerts)
				}
				return
			}
			if want := (Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1"}); err != nil || got != want || !b.has("gen-4") {
				t.Fatalf("%+v, %v, want %+v", got, err, want)
			}
			if to, err := os.Readlink(filepath.Join(b.top, "@gen-4/etc/systemd/system/multi-user.target.wants/a.service")); err != nil || to != "/usr/lib/systemd/system/a.service" {
				t.Errorf("gen-4 enables %q, %v", to, err)
			}
		})
	}
	b := newBox(t)
	bound := UnitBound{Unit: "a.service", BaseGen: 2, BaseDpkg: b.buildable("none")}
	b.units(filepath.Join(b.top, "@gen-2"), "", "l multi-user.target.wants/a.service a.service")
	for _, gen := range []string{"gen-3", "gen-1", "4"} {
		if _, err := Build(bound.Job(gen, "enable"), b.top); err == nil || !strings.Contains(err.Error(), "not above gen-3") {
			t.Errorf("a build of %q with gen-3 on disk: %v", gen, err)
		}
	}
	bound.BaseDpkg = "x"
	if _, err := Build(bound.Job("gen-4", "enable"), b.top); err == nil || !strings.HasPrefix(err.Error(), "stale_base") || b.has("gen-4") {
		t.Errorf("another base: %v", err)
	}
}
