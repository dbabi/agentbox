package sshd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// box makes a fake root: Ubuntu's sshd_config head, an agentbox-admin group with members, and a fake sshd and
// systemctl that log each call to root/calls. The fake sshd prints AllowAgentForwarding $T, or $C for a -C run.
func box(t *testing.T, members string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range map[string]string{
		"etc/ssh/sshd_config":                      "# a comment\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\n",
		"etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication no\n",
		"etc/group": "root:x:0:\nsudo:x:27:boxadmin\nagentbox-admin:x:988:" + members + "\n",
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
