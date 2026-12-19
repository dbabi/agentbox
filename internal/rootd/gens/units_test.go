package gens

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestUnitExecs reads unit files the way systemd's config parser does: only keys that start with Exec, comments
// skipped also inside a continuation, an odd final backslash continues the line as a space, the line ends and the
// byte order mark of read_line_full and config_parse, and the line each assignment starts on.
func TestUnitExecs(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     []Exec
	}{
		{"one", "[Service]\nExecStart=/bin/true\n", []Exec{{2, "ExecStart", "/bin/true"}}},
		{"blanks around key and value", "[Service]\n  ExecStart \t=  /bin/true  \t\n", []Exec{{2, "ExecStart", "/bin/true"}}},
		{"only keys that start with Exec", "[Service]\nType=oneshot\nExecStartPre=-/bin/a\nEnvironment=X=ExecStart=y\nexecstart=/bin/b\nExecReload=/bin/c\n",
			[]Exec{{3, "ExecStartPre", "-/bin/a"}, {6, "ExecReload", "/bin/c"}}},
		{"comments", "# ExecStart=/a\n  ; ExecStart=/b\n\t# x\nExecStart=/c # not a comment\n", []Exec{{4, "ExecStart", "/c # not a comment"}}},
		{"continuation", "ExecStart=/bin/sh -c \\\n  'echo a' \\\n  'echo b'\nExecStop=/x\n",
			[]Exec{{1, "ExecStart", "/bin/sh -c    'echo a'    'echo b'"}, {4, "ExecStop", "/x"}}},
		{"comments inside a continuation", "ExecStart=a \\\n# ExecStart=hidden\n; also\nb\n", []Exec{{1, "ExecStart", "a  b"}}},
		{"an even run of backslashes ends the line", "ExecStart=a \\\\\nExecStop=b\n", []Exec{{1, "ExecStart", `a \\`}, {2, "ExecStop", "b"}}},
		{"a line of one backslash", "ExecStart=a\\\n\\\nb\n", []Exec{{1, "ExecStart", "a  b"}}},
		{"a continuation at the end of the file", "ExecStart=a \\", []Exec{{1, "ExecStart", "a"}}},
		{"an empty line ends a continuation", "ExecStart=a \\\n\nExecStop=b\n", []Exec{{1, "ExecStart", "a"}, {3, "ExecStop", "b"}}},
		{"a key line inside a continuation", "ExecStart=/bin/true \\\nExecStartPost=grub-editenv x\n",
			[]Exec{{1, "ExecStart", "/bin/true  ExecStartPost=grub-editenv x"}}},
		{"line ends", "[Service]\rExecStart=cr\r\nExecStop=crlf\n\rExecReload=lfcr\x00ExecStartPost=nul\n",
			[]Exec{{2, "ExecStart", "cr"}, {3, "ExecStop", "crlf"}, {4, "ExecReload", "lfcr"}, {5, "ExecStartPost", "nul"}}},
		{"a line end twice ends two lines", "\n\nExecStart=a\r\rExecStop=b\x00\nExecReload=c",
			[]Exec{{3, "ExecStart", "a"}, {5, "ExecStop", "b"}, {7, "ExecReload", "c"}}},
		{"the first byte order mark goes", "\xef\xbb\xbfExecStart=a\n\xef\xbb\xbfExecStop=b\n", []Exec{{1, "ExecStart", "a"}}},
		{"a byte order mark on a later line", "X=1\n\xef\xbb\xbfExecStart=a\n", []Exec{{2, "ExecStart", "a"}}},
		{"a byte order mark before a comment sign", "\xef\xbb\xbf#ExecStart=x\nExecStart=a\n", []Exec{{2, "ExecStart", "a"}}},
		{"any section, stray lines", "ExecStart=before\n[Service]\nno equals sign\n=no key\n[Bad section\n[X]ExecStart=y\nExecStop=s\n",
			[]Exec{{1, "ExecStart", "before"}, {7, "ExecStop", "s"}}},
		{"an empty value and a value with =", "ExecStart=\nExecStop=/usr/bin/env A=1 grub-editenv\n",
			[]Exec{{1, "ExecStart", ""}, {2, "ExecStop", "/usr/bin/env A=1 grub-editenv"}}},
		{"vertical tab and form feed are not blanks", "ExecStart=\va\f\n", []Exec{{1, "ExecStart", "\va\f"}}},
		{"empty", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnitExecs([]byte(tc.in)); !slices.Equal(got, tc.want) {
				t.Errorf("UnitExecs(%q)\n got %#v\nwant %#v", tc.in, got, tc.want)
			}
			checkUnitExecs(t, []byte(tc.in))
		})
	}
}

// unitExecsSeeds are FuzzUnitExecs' seeds. The fuzz test lands with the milestone's fuzz list (#745); until then
// TestUnitExecsFuzzSeeds runs its check on each.
var unitExecsSeeds = []string{
	"[Service]\nExecStart=grub-editenv /boot/grub/grubenv unset recordfail\n",
	"[Service]\rExecStart=grub-editenv x\r",
	"\xef\xbb\xbf[Service]\r\nExecStart=a \\\r\n# c\r\n  b\r\n",
	"ExecStart=a \\",
	"ExecStart=a\\\\\\",
	"\x00\n\r\x00ExecStart=\x00=\n",
	"[Socket]\nExecStartPost=/bin/sh -c 'update-grub' \\\n\n\\\n",
	strings.Repeat("ExecStart=x \\\n", 1000) + "y\n",
	"",
}

// TestUnitExecsFuzzSeeds runs FuzzUnitExecs' check on its seeds and on grub2-common's two units.
func TestUnitExecsFuzzSeeds(t *testing.T) {
	seeds := slices.Clone(unitExecsSeeds)
	for _, f := range []string{"testdata/units/grub2-common.service", "testdata/units/grub-initrd-fallback.service"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, string(b))
	}
	for _, s := range seeds {
		checkUnitExecs(t, []byte(s))
	}
}

// checkUnitExecs is FuzzUnitExecs' check: each assignment has an Exec key, a value with no line end and no blanks
// around it, and a line of its own, in order; and a writer that follows any text is found.
func checkUnitExecs(t *testing.T, b []byte) {
	t.Helper()
	line := 0
	for _, e := range UnitExecs(b) {
		if !strings.HasPrefix(e.Key, "Exec") || strings.Contains(e.Key, "=") || strings.TrimRight(e.Key, " \t\n\r") != e.Key ||
			strings.ContainsAny(e.Value, "\n\r\x00") || strings.Trim(e.Value, " \t\n\r") != e.Value || e.Line <= line {
			t.Fatalf("UnitExecs(%q) has %#v after line %d", b, e, line)
		}
		line = e.Line
	}
	got := UnitExecs(append(slices.Clone(b), "\n[Service]\nExecStart=grub-editenv x\n"...))
	if len(got) == 0 || got[len(got)-1].Key != "ExecStart" || got[len(got)-1].Value != "grub-editenv x" || got[len(got)-1].Line <= line {
		t.Fatalf("UnitExecs(%q + a writer) = %#v: no writer", b, got)
	}
}

// fsEntry is a file on a test generation: a symlink if link is set, else a file with body and mode (0644 if 0).
type fsEntry struct {
	path, body, link string
	mode             os.FileMode
}

// genTree writes the entries under a new root, in order.
func genTree(t *testing.T, es []fsEntry) string {
	t.Helper()
	root := t.TempDir()
	for _, e := range es {
		p := filepath.Join(root, e.path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if e.link != "" {
			err = os.Symlink(e.link, p)
		} else {
			m := e.mode
			if m == 0 {
				m = 0o644
			}
			if err = os.WriteFile(p, []byte(e.body), m); err == nil {
				err = os.Chmod(p, m)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// grub2Common are grub2-common's two units (2.14-2ubuntu2.1), verbatim, where the package puts them.
func grub2Common(t *testing.T) []fsEntry {
	var es []fsEntry
	for _, u := range []string{"grub2-common.service", "grub-initrd-fallback.service"} {
		b, err := os.ReadFile(filepath.Join("testdata/units", u))
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, fsEntry{path: "usr/lib/systemd/system/" + u, body: string(b)})
	}
	return es
}

// linkChain: a writer <name>.service in /usr/lib/systemd/system, and in /etc/systemd/system an alias of it to the
// masked ssh.service through n links to /etc/systemd/system.
func linkChain(name string, n int) []fsEntry {
	es := []fsEntry{{path: "usr/lib/systemd/system/" + name + ".service", body: "[Service]\nExecStart=update-grub\n"}}
	prev := "/etc/systemd/system"
	for i := 1; i <= n; i++ {
		l := "opt/" + name + "/" + strconv.Itoa(i)
		es = append(es, fsEntry{path: l, link: prev})
		prev = "/" + l
	}
	return append(es, fsEntry{path: "etc/systemd/system/" + name + ".service", link: prev + "/ssh.service"})
}

func writerLines(ws []GrubWriter) []string {
	var l []string
	for _, w := range ws {
		l = append(l, w.String())
	}
	return l
}

// TestGrubWriters finds the GRUB writers of a generation by what they run: grub2-common's two units, a drop-in, a
// template and an instance's drop-in, a socket, a unit linked from outside the unit dirs, the drop-ins of a name prefix
// and of every service, and SysV scripts, in files with CR or CRLF line ends and continuations. It skips what systemd
// never runs as a GRUB tool: comments, keys that are not Exec, longer names, an alias, a .wants link, a drop-in linked
// to /dev/null or through a missing dir and .., and a script that is not executable. Links resolve inside the
// generation: one out of it reads nothing.
func TestGrubWriters(t *testing.T) {
	outside := t.TempDir()
	evil := filepath.Join(outside, "evil.service")
	if err := os.WriteFile(evil, []byte("[Service]\nExecStart=grub-editenv /boot/grub/grubenv unset x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := genTree(t, append(grub2Common(t),
		fsEntry{path: "etc/systemd/system/ssh.service.d/50-gate.conf", body: "[Service]\nExecStartPost=-/usr/sbin/update-grub2\n"},
		fsEntry{path: "etc/systemd/system/ssh.service.d/60-null.conf", link: "/dev/null"},
		fsEntry{path: "etc/systemd/system/ssh.service.d/70-other.txt", body: "ExecStart=update-grub\n"},
		fsEntry{path: "opt/gate/dropin.conf", body: "[Service]\nExecStartPost=grub-editenv x\n"},
		fsEntry{path: "etc/systemd/system/ssh.service.d/80-broken.conf", link: "/missing/../opt/gate/dropin.conf"},
		fsEntry{path: "usr/lib/systemd/system/gate-boot@.service", body: "[Unit]\nDescription=boot %i next\n\n[Service]\nType=oneshot\nExecStart=/usr/sbin/grub-reboot %i\n"},
		fsEntry{path: "etc/systemd/system/multi-user.target.wants/gate-boot@agentbox-gen-2.service", link: "/usr/lib/systemd/system/gate-boot@.service"},
		fsEntry{path: "etc/systemd/system/gate-boot@x.service.d/10.conf", body: "[Service]\nExecStartPre=grub-set-default 0\n"},
		fsEntry{path: "usr/local/lib/systemd/system/gate.socket",
			body: "[Socket]\nListenStream=/run/gate.sock\nExecStartPost=/bin/sh -c 'grub-editenv /boot/grub/grubenv set x=1 && update-grub'\n"},
		fsEntry{path: "etc/systemd/system/cont.service", body: "[Service]\nExecStart=/bin/sh -c \\\n# grub-install in a comment\n  'grub-mkconfig -o /boot/grub/grub.cfg'\n" +
			"Description=grub-install outside an Exec key\n# ExecStart=grub-install\nExecStop=/usr/lib/grub/grub-mkconfig_lib update-grubx xgrub-install\n"},
		fsEntry{path: "etc/systemd/system/crlf.service", body: "[Service]\r\nExecStart=grub-editenv x\r\n"},
		fsEntry{path: "etc/systemd/system/cr.service", body: "[Service]\rExecStart=grub-editenv y\r"},
		fsEntry{path: "etc/systemd/system/dash-.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "opt/gate/linked.service", body: "[Service]\nExecStart=/usr/sbin/grub-set-default 1\n"},
		fsEntry{path: "etc/systemd/system/linked.service", link: "/opt/gate/linked.service"},
		fsEntry{path: "etc/systemd/system/dbus-org.gate.service", link: "/usr/lib/systemd/system/grub2-common.service"},
		fsEntry{path: "etc/systemd/system/escape.service", link: "../../../../../../../../../../../../.." + evil},
		fsEntry{path: "etc/systemd/system/escape2.service", link: evil},
		fsEntry{path: "etc/systemd/system/gate-.service.d/x.conf", body: "[Service]\nExecStartPre=update-grub\n"},
		fsEntry{path: "usr/lib/systemd/system/service.d/90-gate.conf", body: "[Service]\nExecStopPost=grub-editenv /boot/grub/grubenv unset x\n"},
		fsEntry{path: "etc/init.d/grub-common", mode: 0o755,
			body: "#!/bin/sh\n# grub-common: record a good boot for GRUB\ncase \"$1\" in\nstart)\n\tgrub-editenv /boot/grub/grubenv unset recordfail\n\t;;\nesac\n"},
		fsEntry{path: "etc/init.d/quiet.sh", mode: 0o755, body: "#!/bin/sh\n  # update-grub in a comment\necho update-grubbed\n"},
		fsEntry{path: "etc/init.d/shebang", mode: 0o755, body: "#!/usr/sbin/grub-install\n"},
		fsEntry{path: "etc/init.d/skeleton", mode: 0o644, body: "#!/bin/sh\nupdate-grub\n"},
	))
	ws, err := GrubWriters(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cont.service runs grub-mkconfig (/etc/systemd/system/cont.service:2)",
		"cr.service runs grub-editenv (/etc/systemd/system/cr.service:2)",
		"crlf.service runs grub-editenv (/etc/systemd/system/crlf.service:2)",
		"dash-.service runs update-grub (/etc/systemd/system/dash-.service:2)",
		"gate-.service runs update-grub (/etc/systemd/system/gate-.service.d/x.conf:2)",
		"gate-boot@x.service runs grub-set-default (/etc/systemd/system/gate-boot@x.service.d/10.conf:2)",
		"linked.service runs grub-set-default (/opt/gate/linked.service:2)",
		"ssh.service runs update-grub2 (/etc/systemd/system/ssh.service.d/50-gate.conf:2)",
		"gate.socket runs grub-editenv (/usr/local/lib/systemd/system/gate.socket:3)",
		"gate.socket runs update-grub (/usr/local/lib/systemd/system/gate.socket:3)",
		"gate-boot@.service runs grub-reboot (/usr/lib/systemd/system/gate-boot@.service:6)",
		"grub-initrd-fallback.service runs grub-editenv (/usr/lib/systemd/system/grub-initrd-fallback.service:10)",
		"grub-initrd-fallback.service runs grub-editenv (/usr/lib/systemd/system/grub-initrd-fallback.service:11)",
		"grub2-common.service runs grub-editenv (/usr/lib/systemd/system/grub2-common.service:11)",
		"grub2-common.service runs grub-editenv (/usr/lib/systemd/system/grub2-common.service:12)",
		"service runs grub-editenv (/usr/lib/systemd/system/service.d/90-gate.conf:2)",
		"grub-common.service runs grub-editenv (/etc/init.d/grub-common:5)",
		"shebang.service runs grub-install (/etc/init.d/shebang:1)",
	}
	if got := writerLines(ws); !slices.Equal(got, want) {
		t.Fatalf("GrubWriters:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// the error names each writer and ends with the fix
	msg := grubWritersError(ws).Error()
	if !strings.HasPrefix(msg, "GRUB writer check: "+strings.Join(want, "; ")+". ") || !strings.HasSuffix(msg,
		"Fix it on the running box, then apply again: systemctl mask cont.service cr.service crlf.service dash-.service gate-boot@x.service linked.service ssh.service "+
			"gate.socket gate-boot@.service grub-initrd-fallback.service grub2-common.service grub-common.service shebang.service; remove each drop-in "+
			"that reaches more than one unit, or plan without the package that ships it: /etc/systemd/system/gate-.service.d/x.conf "+
			"/usr/lib/systemd/system/service.d/90-gate.conf") {
		t.Errorf("error:\n%s", msg)
	}
	if msg := grubWritersError(ws[:1]).Error(); !strings.HasSuffix(msg, ": systemctl mask cont.service") {
		t.Errorf("one writer's error:\n%s", msg)
	}
	if _, err := GrubWriters(filepath.Join(root, "missing")); err == nil {
		t.Error("GrubWriters on a missing root passed")
	}
	if ws, err := GrubWriters(t.TempDir()); err != nil || len(ws) != 0 {
		t.Errorf("an empty tree: %v %v", ws, err)
	}
}

// TestGrubWritersMasked: only a mask clears a unit, and only the mask systemd reads first: a link to /dev/null (also
// relative, also above /etc/systemd/system) or an empty file, for the unit itself, through an alias, or for an
// instance's template. A unit that is disabled, one masked in a lower unit dir or behind a link systemd skips, an
// instance with its own file, also for its template's drop-in, and a drop-in for a name prefix or every service stay
// writers.
func TestGrubWritersMasked(t *testing.T) {
	root := genTree(t, slices.Concat(append(grub2Common(t),
		// gen-1's masks
		fsEntry{path: "etc/systemd/system/grub2-common.service", link: "/dev/null"},
		fsEntry{path: "etc/systemd/system/grub-initrd-fallback.service", body: ""},
		// a writer in /etc/systemd/system itself, masked above it
		fsEntry{path: "etc/systemd/system/cont.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system.control/cont.service", link: "../../../dev/null"},
		// masked below the writer's own file: systemd reads the writer
		fsEntry{path: "etc/systemd/system/low.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "usr/lib/systemd/system/low.service", link: "/dev/null"},
		// a template mask covers it and its instance's drop-in, not an instance with a file of its own, which the
		// template's drop-in reaches too; an instance's alias to the template is the template's
		fsEntry{path: "usr/lib/systemd/system/gate-boot@.service", body: "[Service]\nExecStart=grub-reboot %i\n"},
		fsEntry{path: "etc/systemd/system/gate-boot@.service", link: "/dev/null"},
		fsEntry{path: "etc/systemd/system/gate-boot@x.service.d/10.conf", body: "[Service]\nExecStartPre=grub-set-default 0\n"},
		fsEntry{path: "usr/lib/systemd/system/gate-boot@y.service", body: "[Service]\nExecStart=grub-reboot y\n"},
		fsEntry{path: "etc/systemd/system/gate-boot@.service.d/20.conf", body: "[Service]\nExecStartPost=grub-editenv x\n"},
		fsEntry{path: "etc/systemd/system/gate-boot@z.service", link: "gate-boot@.service"},
		// links systemd skips, so it reads the writer below them: an alias to another type, from a plain name to a
		// template or to itself, and links through a missing dir and a .. that would reach a mask; a . there is no
		// matter, so broken2 is an alias of a masked unit
		fsEntry{path: "usr/lib/systemd/system/bad-type.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/bad-type.service", link: "/usr/lib/systemd/system/real.socket"},
		fsEntry{path: "usr/lib/systemd/system/bad-name.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/bad-name.service", link: "gate-boot@.service"},
		fsEntry{path: "usr/lib/systemd/system/self.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/self.service", link: "/usr/lib/systemd/system/self.service"},
		fsEntry{path: "usr/lib/systemd/system/broken.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/broken.service", link: "/missing/../dev/null"},
		fsEntry{path: "usr/lib/systemd/system/broken2.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/broken2.service", link: "/etc/systemd/system/missing/x/./ssh.service"},
		fsEntry{path: "usr/lib/systemd/system/broken3.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/broken3.service", link: "missing/../ssh.service"},
		// systemd also skips an alias to a name it refuses (unit_name_is_valid), and a link through more links than
		// its chase follows (31; linkChain below): at 31 the alias of a masked unit clears the writer, at 32 it stays
		fsEntry{path: "usr/lib/systemd/system/inv.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/bad!name.service", link: "/dev/null"},
		fsEntry{path: "etc/systemd/system/inv.service", link: "bad!name.service"},
		// a unit file's own mask clears it, also when its name ends in -, as a name prefix's drop-in dir does
		fsEntry{path: "usr/lib/systemd/system/dash-.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/dash-.service", link: "/dev/null"},
		fsEntry{path: "usr/lib/systemd/system/dash-@x.service", body: "[Service]\nExecStart=update-grub\n"},
		fsEntry{path: "etc/systemd/system/dash-@x.service", link: "/dev/null"},
		// a drop-in of a masked unit
		fsEntry{path: "etc/systemd/system/ssh.service.d/50-gate.conf", body: "[Service]\nExecStartPost=update-grub2\n"},
		fsEntry{path: "etc/systemd/system/ssh.service", link: "/dev/null"},
		// an alias whose unit is masked
		fsEntry{path: "usr/local/lib/systemd/system/gate.socket", body: "[Socket]\nExecStartPost=grub-editenv x\n"},
		fsEntry{path: "usr/lib/systemd/system/real.socket", body: "[Socket]\nListenStream=/run/real.sock\n"},
		fsEntry{path: "etc/systemd/system/gate.socket", link: "/usr/lib/systemd/system/real.socket"},
		fsEntry{path: "etc/systemd/system/real.socket", link: "/dev/null"},
		// a SysV script whose unit is masked, and one whose is not
		fsEntry{path: "etc/init.d/grub-common", mode: 0o755, body: "#!/bin/sh\ngrub-editenv /boot/grub/grubenv unset recordfail\n"},
		fsEntry{path: "etc/systemd/system/grub-common.service", link: "/dev/null"},
		fsEntry{path: "etc/init.d/other.sh", mode: 0o755, body: "#!/bin/sh\nupdate-grub\n"},
		// disabled, never enabled: still a writer
		fsEntry{path: "usr/lib/systemd/system/gate-off.service", body: "[Service]\nExecStart=grub-install\n[Install]\nWantedBy=multi-user.target\n"},
		// no mask reaches every unit a prefix or type drop-in does
		fsEntry{path: "etc/systemd/system/gate-.service.d/x.conf", body: "[Service]\nExecStartPre=update-grub\n"},
		fsEntry{path: "etc/systemd/system/gate-.service", link: "/dev/null"},
		fsEntry{path: "usr/lib/systemd/system/service.d/90-gate.conf", body: "[Service]\nExecStopPost=grub-editenv x\n"},
		fsEntry{path: "etc/systemd/system/service", link: "/dev/null"},
	), linkChain("chain31", 31), linkChain("chain32", 32)))
	ws, err := GrubWriters(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"gate-.service runs update-grub (/etc/systemd/system/gate-.service.d/x.conf:2)",
		"gate-boot@y.service runs grub-editenv (/etc/systemd/system/gate-boot@.service.d/20.conf:2)",
		"low.service runs update-grub (/etc/systemd/system/low.service:2)",
		"bad-name.service runs update-grub (/usr/lib/systemd/system/bad-name.service:2)",
		"bad-type.service runs update-grub (/usr/lib/systemd/system/bad-type.service:2)",
		"broken.service runs update-grub (/usr/lib/systemd/system/broken.service:2)",
		"broken3.service runs update-grub (/usr/lib/systemd/system/broken3.service:2)",
		"chain32.service runs update-grub (/usr/lib/systemd/system/chain32.service:2)",
		"gate-boot@y.service runs grub-reboot (/usr/lib/systemd/system/gate-boot@y.service:2)",
		"gate-off.service runs grub-install (/usr/lib/systemd/system/gate-off.service:2)",
		"inv.service runs update-grub (/usr/lib/systemd/system/inv.service:2)",
		"self.service runs update-grub (/usr/lib/systemd/system/self.service:2)",
		"service runs grub-editenv (/usr/lib/systemd/system/service.d/90-gate.conf:2)",
		"other.service runs update-grub (/etc/init.d/other.sh:2)",
	}
	if got := writerLines(ws); !slices.Equal(got, want) {
		t.Errorf("GrubWriters:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestReleaseUnitsNoGrubWriter: the release's units, installed as install.sh does, beside grub2-common's two units
// with gen-1's masks, give no writer, so no build fails on agentbox's own units. Each service's Exec lines are read.
func TestReleaseUnitsNoGrubWriter(t *testing.T) {
	units, err := filepath.Glob("../../../systemd/*")
	if err != nil || len(units) < 20 {
		t.Fatalf("release units: %v %v", units, err)
	}
	es := append(grub2Common(t), fsEntry{path: "etc/systemd/system/grub2-common.service", link: "/dev/null"},
		fsEntry{path: "etc/systemd/system/grub-initrd-fallback.service", link: "/dev/null"})
	for _, u := range units {
		b, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(u, ".service") && len(UnitExecs(b)) == 0 {
			t.Errorf("%s: no Exec line read", u)
		}
		es = append(es, fsEntry{path: "etc/systemd/system/" + filepath.Base(u), body: string(b)})
	}
	ws, err := GrubWriters(genTree(t, es))
	if err != nil || len(ws) != 0 {
		t.Errorf("release units: %q %v", writerLines(ws), err)
	}
}
