package sshd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ubuntuDefault is /etc/default/ssh as Ubuntu 26.04's openssh-server ships it.
const ubuntuDefault = "# Default settings for openssh-server. This file is sourced by /bin/sh from\n# /etc/init.d/ssh.\n\n" +
	"# Options to pass to sshd\nSSHD_OPTS=\n"

// box makes a fake root: Ubuntu's sshd_config head and /etc/default/ssh, an agentbox-admin group with members, and a
// fake sshd and systemctl that log each call to root/calls. The fake sshd prints AllowAgentForwarding $T, or $C for a
// -C run.
func box(t *testing.T, members string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range map[string]string{
		"etc/ssh/sshd_config":                      "# a comment\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\n",
		"etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication no\n",
		"etc/default/ssh":                          ubuntuDefault,
		"etc/group":                                "root:x:0:\nsudo:x:27:boxadmin\nagentbox-admin:x:988:" + members + "\n",
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(body), 0o644)
	}
	for p, body := range map[string]string{
		"usr/sbin/sshd": `echo "sshd $*" >> "$R/calls"
case $1 in
-t) [ -d "$R/run/sshd" ] || { echo "Missing privilege separation directory: /run/sshd" >&2; exit 255; }; exit ${TEXIT:-0} ;;
-T) echo "port 22"; [ $# -eq 1 ] && v=$T || v=$C; [ "$v" = none ] || echo "AllowAgentForwarding $v"; echo "x11forwarding no" ;;
esac`,
		"usr/bin/systemctl": `echo "systemctl $*" >> "$R/calls"`,
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	t.Setenv("R", root)
	t.Setenv("T", "no")
	t.Setenv("C", "no")
	t.Setenv("TEXIT", "0")
	return root
}

func calls(t *testing.T, root string) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(root, "calls"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// TestReconcileWrites: the drop-in is written whole, 0644, over any other content and mode, with no temp file left in
// sshd_config.d. With no sshd installed, that is all: nothing runs and no /run/sshd appears.
func TestReconcileWrites(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, DropIn)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("AllowAgentForwarding yes\n"), 0o666)
	os.Chmod(p, 0o666)
	for range 2 {
		if err := Reconcile(root); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil || string(b) != dropIn || !strings.Contains(string(b), "\nAllowAgentForwarding no\n") {
			t.Fatalf("%s holds %q, %v", DropIn, b, err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: mode %v, %v; want 0644", DropIn, fi.Mode(), err)
		}
		if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
			t.Fatalf("sshd_config.d holds %v, want the drop-in alone", ents)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "run/sshd")); err == nil {
		t.Error("made /run/sshd with no sshd installed")
	}
}

// TestReconcileChecks: sshd -t, then sshd -T and sshd -T -C for each agentbox-admin member must give
// AllowAgentForwarding no, and the Match scan must pass, before the one reload. A failed check reloads nothing.
func TestReconcileChecks(t *testing.T) {
	c := func(u string) string { return "sshd -T -C user=" + u + ",host=localhost,addr=127.0.0.1" }
	ok := []string{"sshd -t", "sshd -T", c("boxadmin"), c("alice"), "systemctl try-reload-or-restart ssh.service"}
	root := box(t, "boxadmin,alice")
	if err := Reconcile(root); err != nil {
		t.Fatal(err)
	}
	if got := calls(t, root); !slices.Equal(got, ok) {
		t.Fatalf("ran %q, want %q", got, ok)
	}
	if fi, err := os.Stat(filepath.Join(root, "run/sshd")); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Errorf("/run/sshd: %v, %v; want a 0755 dir", fi, err)
	}
	// OpenSSH before 10 prints keywords in lowercase
	root = box(t, "")
	t.Setenv("T", "No")
	if err := Reconcile(root); err != nil || !slices.Equal(calls(t, root), []string{"sshd -t", "sshd -T", ok[4]}) {
		t.Errorf("no admins: %v, ran %q", err, calls(t, root))
	}
	for _, tc := range []struct {
		name, env, val, want string
		ran                  int // calls before the failure
	}{
		{"sshd -t fails", "TEXIT", "1", "sshd -t", 1},
		{"an earlier file turns forwarding on", "T", "yes", `sshd -T gives AllowAgentForwarding "yes"`, 2},
		{"sshd -T prints no AllowAgentForwarding", "T", "none", `AllowAgentForwarding ""`, 2},
		{"a Match block turns it on for the admin", "C", "yes", `user=boxadmin,host=localhost,addr=127.0.0.1 gives AllowAgentForwarding "yes"`, 3},
	} {
		root := box(t, "boxadmin,alice")
		t.Setenv(tc.env, tc.val)
		err := Reconcile(root)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", tc.name, err, tc.want)
		}
		if got := calls(t, root); !slices.Equal(got, ok[:tc.ran]) {
			t.Errorf("%s: ran %q, want %q and no reload", tc.name, got, ok[:tc.ran])
		}
	}
	root = box(t, "boxadmin")
	os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config.d/60-gate.conf"), []byte("Match User boxadmin\n  AllowAgentForwarding yes\n"), 0o644)
	if err := Reconcile(root); err == nil || !strings.Contains(err.Error(), "60-gate.conf line 2") || slices.Contains(calls(t, root), ok[4]) {
		t.Errorf("a Match block the fake sshd -T -C misses: %v, ran %q; want refused, no reload", err, calls(t, root))
	}
	// ssh.service runs sshd -D $SSHD_OPTS: an -o there overrides every config file, and no sshd -T here sees it (#565)
	root = box(t, "boxadmin,alice")
	os.WriteFile(filepath.Join(root, "etc/default/ssh"), []byte(ubuntuDefault+"SSHD_OPTS=\"-o AllowAgentForwarding=yes\"\n"), 0o644)
	if err := Reconcile(root); err == nil || !strings.Contains(err.Error(), "/etc/default/ssh line 6: SSHD_OPTS") || !slices.Equal(calls(t, root), ok[:4]) {
		t.Errorf("SSHD_OPTS that turns forwarding on: %v, ran %q; want refused after the checks, no reload", err, calls(t, root))
	}
	root = box(t, "boxadmin")
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\n"), 0o644)
	if err := Reconcile(root); err == nil || !strings.Contains(err.Error(), "no group agentbox-admin") || slices.Contains(calls(t, root), ok[4]) {
		t.Errorf("no agentbox-admin group: %v, ran %q", err, calls(t, root))
	}
}

// TestScan: an AllowAgentForwarding other than no in a Match block is refused wherever sshd would read it, and
// nothing else is.
func TestScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string // under etc/ssh/
		bad   string            // "" passes; else a part of the error
	}{
		{"Ubuntu's config with the drop-in", map[string]string{"sshd_config.d/50-agentbox.conf": dropIn}, ""},
		{"a global yes, which sshd -T shows", map[string]string{"sshd_config.d/10-x.conf": "AllowAgentForwarding yes\n"}, ""},
		{"Match User", map[string]string{"sshd_config.d/60-m.conf": "Match User boxadmin\n  AllowAgentForwarding yes\n"}, "60-m.conf line 2"},
		{"Match block sets no", map[string]string{"sshd_config.d/60-m.conf": "Match User boxadmin\n  AllowAgentForwarding no\n  X11Forwarding no\n"}, ""},
		{"Match all", map[string]string{"sshd_config.d/60-m.conf": "Match all\nAllowAgentForwarding yes\n"}, "line 2"},
		{"keyword case and =", map[string]string{"sshd_config.d/60-m.conf": "match address 10.0.0.0/8\nallowagentforwarding=YES\n"}, "line 2"},
		{"spaces around =", map[string]string{"sshd_config.d/60-m.conf": "Match Group sudo\n\tAllowAgentForwarding = yes\n"}, "line 2"},
		{"quoted keyword and value", map[string]string{"sshd_config.d/60-m.conf": "Match User x\n\"AllowAgentForwarding\" \"yes\"\n"}, "line 2"},
		{"no value", map[string]string{"sshd_config.d/60-m.conf": "Match User x\nAllowAgentForwarding\n"}, "line 2"},
		{"comments", map[string]string{"sshd_config.d/60-m.conf": "# Match User x\n#AllowAgentForwarding yes\nAllowAgentForwarding no # yes\n"}, ""},
		{"Match in the main config, below the Include", map[string]string{"sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nMatch User x\n    X11Forwarding no\nAllowAgentForwarding yes\n"}, "sshd_config line 4"},
		{"a Match in an included file ends with it", map[string]string{"sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nAllowAgentForwarding yes\n",
			"sshd_config.d/60-m.conf": "Match User x\n  X11Forwarding no\n"}, ""},
		{"a file included in a Match block is inside it", map[string]string{"sshd_config": "Match User x\nInclude extra/*.conf\n",
			"extra/a.conf": "AllowAgentForwarding yes\n"}, "a.conf line 1"},
		{"Include= relative to /etc/ssh, two patterns", map[string]string{"sshd_config": "Include=none/*.conf  extra/b.conf # c.conf\n",
			"extra/b.conf": "Match User x\nAllowAgentForwarding yes\n", "extra/c.conf": "Match User x\nAllowAgentForwarding yes\n"}, "b.conf line 2"},
		{"Include in lexical order: the first refusal", map[string]string{"sshd_config.d/70-m.conf": "Match User y\nAllowAgentForwarding yes\n",
			"sshd_config.d/60-m.conf": "Match User x\nAllowAgentForwarding yes\n"}, "60-m.conf"},
		{"a quoted Include", map[string]string{"sshd_config": "Include \"/etc/ssh/my dir/*.conf\"\n"}, "an Include with quotes"},
		{"an Include of ~", map[string]string{"sshd_config": "Include ~/x.conf\n"}, "a ~ path"},
		{"an Include with a non-ASCII space", map[string]string{"sshd_config": "Include /etc/ssh/a\u00a0b.conf\n"}, "printable ASCII"},
		{"an Include loop", map[string]string{"sshd_config": "Include /etc/ssh/sshd_config\n"}, "nested more than 16 deep"},
	} {
		root := t.TempDir()
		files := map[string]string{"sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"}
		for k, v := range tc.files {
			files[k] = v
		}
		for p, body := range files {
			p = filepath.Join(root, "etc/ssh", p)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte(body), 0o644)
		}
		err := scan(root, filepath.Join(root, "etc/ssh/sshd_config"), false, 0)
		if tc.bad == "" && err != nil || tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.bad)
		}
	}
}

// TestOpts: a line that may set SSHD_OPTS to anything but empty is refused, read as systemd reads an EnvironmentFile=,
// and a file that leaves it empty, or is missing, passes.
func TestOpts(t *testing.T) {
	if err := opts(filepath.Join(t.TempDir(), "ssh")); err != nil {
		t.Errorf("no file: %v", err)
	}
	if err := opts(t.TempDir()); err == nil {
		t.Error("a file it can't read passed") // as for a config file the scan can't read
	}
	for _, tc := range []struct{ name, body, bad string }{ // bad: "" passes; else a part of the error
		{"Ubuntu's file", ubuntuDefault, ""},
		{"empty quotes", "SSHD_OPTS=\"\"\nSSHD_OPTS=''\n", ""},
		{"spaces, tabs and CRLF", " \tSSHD_OPTS= \t\r\n", ""},
		{"comments that name it", "#SSHD_OPTS=\"-o AllowAgentForwarding=yes\"\n  ; SSHD_OPTS=-p 2222\n", ""},
		{"another variable", "OTHER_OPTS=-o AllowAgentForwarding=yes\n", ""},
		{"an -o after Ubuntu's empty one", ubuntuDefault + "SSHD_OPTS=\"-o AllowAgentForwarding=yes\"\n", "line 6: SSHD_OPTS must be empty"},
		{"any option", "SSHD_OPTS=-p 2222\n", "line 1"},
		{"another config", "SSHD_OPTS='-f /etc/ssh/other_config'\n", "line 1"},
		{"spaces around =", "SSHD_OPTS = -oAllowAgentForwarding=yes\n", "line 1"},
		{"export", "export SSHD_OPTS=-oAllowAgentForwarding=yes\n", "line 1"},
		{"a CR ends a comment", "# Options to pass to sshd\rSSHD_OPTS=-oAllowAgentForwarding=yes\n", "line 1"},
		{"lines counted at LF", "SSHD_OPTS=\r\nSSHD_OPTS=-oAllowAgentForwarding=yes\r\n", "line 2"},
		{"a continued line", "SSHD_OPTS=\\\n-oAllowAgentForwarding=yes\n", "line 1"},
		{"a # after the =, which systemd keeps", "SSHD_OPTS= # none\n", "line 1"},
		{"a vertical tab, no space to systemd", "SSHD_OPTS=\v\n", "line 1"},
	} {
		p := filepath.Join(t.TempDir(), "ssh")
		os.WriteFile(p, []byte(tc.body), 0o644)
		err := opts(p)
		if tc.bad == "" && err != nil || tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.bad)
		}
	}
}
