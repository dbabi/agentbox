package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/rootd"
)

// #736: a test hook on a box with no test-box file stops each daemon that reads one at its first start check, with
// rootd's refusal status, which their units keep from restarting: one journal line names the hooks and the file. An
// empty value is no hook, and the test-box file lets the start go on.
func TestHookGuard(t *testing.T) {
	saved := testBox
	t.Cleanup(func() { testBox = saved })
	testBox = filepath.Join(t.TempDir(), "test-box")
	t.Setenv("AGENTBOX_TEST_NO_LAUNCH", "1")
	t.Setenv("AGENTBOX_TEST_GATE_EFFECT", "/run/x")
	t.Setenv("AGENTBOX_TEST_CLI", "")
	for _, d := range []string{"rootd", "agentboxd", "auditd", "proxy", "keys"} {
		err := run([]string{d})
		want := d + ": test hooks AGENTBOX_TEST_GATE_EFFECT AGENTBOX_TEST_NO_LAUNCH are set but " + testBox + " is absent, refusing to start: "
		if !errors.Is(err, rootd.ErrRefused) || !strings.HasPrefix(err.Error(), want) || exitStatus(err) != rootd.ExitRefused || strings.Contains(err.Error(), "/run/x") {
			t.Errorf("%s with hooks and no test-box file: exit %d: %v", d, exitStatus(err), err)
		}
	}
	if err := os.WriteFile(testBox, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// past the guard, rootd's next check refuses the empty gen/: the hooks run only on a test box
	if err := run([]string{"rootd", "--gen-dir", t.TempDir()}); err == nil || !strings.HasPrefix(err.Error(), "op registry mismatch") {
		t.Errorf("rootd with hooks on a test box: %v", err)
	}
	if h := hookNames([]string{"AGENTBOX_TEST_B=1", "PATH=/bin", "AGENTBOX_TEST_A=x=y", "AGENTBOX_TEST_C=", "AGENTBOX_TESTX=1", "AGENTBOX_TEST_A=z"}); !slices.Equal(h, []string{"AGENTBOX_TEST_A", "AGENTBOX_TEST_B"}) {
		t.Errorf("hookNames: %v", h)
	}
	for _, u := range []string{"agentbox-rootd.service", "agentboxd.service", "agentbox-auditd.service", "agentbox-proxy.service", "agentbox-keys.service"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "systemd", u))
		if err != nil || !slices.Contains(strings.Split(string(b), "\n"), "RestartPreventExitStatus=78") {
			t.Errorf("%s does not keep a refused start from restarting: %v", u, err)
		}
	}
}

// #746: AGENTBOX_TEST_APPS is <agent>/<app> pairs, and AGENTBOX_TEST_MISSING_APPS app names, each in its grammar: a
// malformed value refuses rootd's or agentboxd's start with the refusal status, so a gate's typo never passes as a box
// with no apps or no missing app. An empty value is no hook.
func TestAppHooks(t *testing.T) {
	if got, err := testApps("claude/web,codex/web,claude/api"); err != nil || !slices.Equal(got, []string{"claude/web", "codex/web", "claude/api"}) {
		t.Errorf("AGENTBOX_TEST_APPS: %v %v", got, err)
	}
	if got, err := missingApps("other,web"); err != nil || !slices.Equal(got, []string{"other", "web"}) {
		t.Errorf("AGENTBOX_TEST_MISSING_APPS: %v %v", got, err)
	}
	for _, f := range []func(string) ([]string, error){testApps, missingApps} {
		if got, err := f(""); got != nil || err != nil {
			t.Errorf("an empty hook: %v %v", got, err)
		}
	}
	for _, v := range []string{"claude", "claude/", "/web", "claude/web/x", "Claude/web", "claude/my-app", "claude/web,", "claude/Web"} {
		if _, err := testApps(v); !errors.Is(err, rootd.ErrRefused) || exitStatus(err) != rootd.ExitRefused {
			t.Errorf("AGENTBOX_TEST_APPS=%s: %v", v, err)
		}
	}
	for _, v := range []string{"Web", "my-app", "web,", ",web", "web/x", "1web"} {
		if _, err := missingApps(v); !errors.Is(err, rootd.ErrRefused) || exitStatus(err) != rootd.ExitRefused {
			t.Errorf("AGENTBOX_TEST_MISSING_APPS=%s: %v", v, err)
		}
	}
}

// #116: AGENTBOX_TEST_KERNEL_FLOOR is a kernel version, and AGENTBOX_TEST_KERNEL_INDEX a file that names an index and its
// key. #623: AGENTBOX_TEST_COMMIT_DELAY is a time of at most a second. Another value refuses rootd's start, so a gate's typo
// never passes as a box with no hook.
func TestRootdHooks(t *testing.T) {
	saved := testBox
	t.Cleanup(func() { testBox = saved })
	dir := t.TempDir()
	testBox = filepath.Join(dir, "test-box")
	index := filepath.Join(dir, "index.json")
	for f, b := range map[string]string{testBox: "", index: `{"uri":"http://192.0.2.1/ubuntu","keyFile":"/k.gpg"}`} {
		if err := os.WriteFile(f, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for hook, vs := range map[string][]string{"AGENTBOX_TEST_KERNEL_FLOOR": {"7.0.0-99", "7.0.0-99-generic", "7.0.0", "99", "7.0.0-99 "}, "AGENTBOX_TEST_KERNEL_INDEX": {index, index + ".none", testBox},
		"AGENTBOX_TEST_COMMIT_DELAY": {"50ms", "50", "0", "-1ms", "2s", "50ms "}} {
		for i, v := range vs {
			t.Setenv(hook, v)
			err := run([]string{"rootd", "--gen-dir", dir})
			if i == 0 && (err == nil || !strings.HasPrefix(err.Error(), "op registry mismatch")) { // rootd's next check, of the empty gen/
				t.Errorf("%s=%s: %v", hook, v, err)
			}
			if i > 0 && (!errors.Is(err, rootd.ErrRefused) || exitStatus(err) != rootd.ExitRefused || !strings.HasPrefix(err.Error(), "rootd: "+hook)) {
				t.Errorf("%s=%s: %v", hook, v, err)
			}
		}
		t.Setenv(hook, "")
	}
}

// #736: no file the release installs from systemd/ or install/ names a test hook: only a gate's drop-in sets one.
func TestNoHookShips(t *testing.T) {
	n := 0
	for _, dir := range []string{"systemd", "install"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			n++
			b, err := os.ReadFile(p)
			if err == nil && strings.Contains(string(b), hookPrefix) {
				t.Errorf("%s names a test hook", p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 30 {
		t.Fatalf("read %d files under systemd/ and install/", n)
	}
}

// fakeUnits has agentbox status read the hooks of units from show, the systemctl show output it stands in for.
func fakeUnits(t *testing.T, units []string, show string) {
	su, ss := statusUnits, systemctlShow
	t.Cleanup(func() { statusUnits, systemctlShow = su, ss })
	statusUnits = func() []string { return units }
	systemctlShow = func(u []string) ([]byte, error) {
		if !slices.Equal(u, units) {
			t.Errorf("systemctl show %v, want %v", u, units)
		}
		return []byte(show), nil
	}
}

// #736, w4-registry: agentbox status prints rootd's status reply a section at a time, in its fixed order whatever the
// reply's, the agents' taint (#951), their facts (#963), the ones near a cap on asks (#975) and the removed agents whose data
// isn't gone yet (#1014) last, then each unit's test hooks; --banner prints only the hooks, only when one is on or the box is a test box, with no call to rootd.
func TestStatus(t *testing.T) {
	saved := testBox
	t.Cleanup(func() { testBox = saved })
	testBox = filepath.Join(t.TempDir(), "test-box")
	digest := strings.Repeat("ab", 32)
	got := fakeAdmin(t, `{"zzz":{"x":1},"cleanup":{"pi#3":"removed"},"asks":{"codex":"16 of 20 asks in 24 h; 36 of 40 asked operations in 24 h","claude":"17 of 20 asks in 24 h"},"memory":{"old#2":"1 fact waits for review","claude":"0 of 50 facts bound"},"taint":{"codex":"clean","claude":"tainted\u001b[2J"},"kernel":{"lagDays":3},"ok":true,"decide":{"state":"on"},`+
		`"release":{"version":"0.7.0","registryDigest":"`+digest+`"}}`)
	fakeUnits(t, []string{"agentbox-rootd.service", "agentboxd.service", "agentbox-proxy.service"},
		"Id=agentbox-rootd.service\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 \"AGENTBOX_TEST_GATE_EFFECT=/run/a b\" LANG=C\n\n"+
			"Environment=AGENTBOX_TEST_CLI=\nId=agentboxd.service\n\nId=agentbox-proxy.service\nEnvironment=\n")
	out, err := stdout(t, func() error { return run([]string{"status"}) })
	want := "release\n  registryDigest: " + digest + "\n  version: 0.7.0\nkernel\n  lagDays: 3\ndecide\n  state: on\n" +
		"taint\n  claude: tainted\\u001b[2J\n  codex: clean\nmemory\n  claude: 0 of 50 facts bound\n  old#2: 1 fact waits for review\n" +
		"asks\n  claude: 17 of 20 asks in 24 h\n  codex: 16 of 20 asks in 24 h; 36 of 40 asked operations in 24 h\ncleanup\n  pi#3: removed\n" +
		"test hooks\n  agentbox-rootd.service: AGENTBOX_TEST_GATE_EFFECT AGENTBOX_TEST_NO_LAUNCH\n"
	if err != nil || string(out) != want {
		t.Errorf("status: %v\n got %q\nwant %q", err, out, want)
	}
	if l := got(); len(l) != 1 || l[0] != `{"op":"status"}` {
		t.Errorf("status sent %q", l)
	}
	if out, err := stdout(t, func() error { return run([]string{"status", "--banner"}) }); err != nil ||
		string(out) != "test hooks\n  agentbox-rootd.service: AGENTBOX_TEST_GATE_EFFECT AGENTBOX_TEST_NO_LAUNCH\n" {
		t.Errorf("banner: %v %q", err, out)
	}
	if l := got(); len(l) != 1 {
		t.Errorf("the banner called rootd: %q", l)
	}
	// a box with no hook and no test-box file shows no banner; a test box with none says so
	fakeUnits(t, []string{"agentboxd.service"}, "Id=agentboxd.service\nEnvironment=LANG=C\n")
	if out, err := stdout(t, func() error { return run([]string{"status", "--banner"}) }); err != nil || len(out) != 0 {
		t.Errorf("banner on a box with no hooks: %v %q", err, out)
	}
	os.WriteFile(testBox, nil, 0o644)
	if out, err := stdout(t, func() error { return run([]string{"status", "--banner"}) }); err != nil ||
		string(out) != "test hooks (a test box: "+testBox+" exists)\n  none\n" {
		t.Errorf("banner on a test box: %v %q", err, out)
	}
}

// #736: reconcile writes the login banner's script into update-motd.d at every boot, and only there: it rewrites a
// changed one and its mode, and writes nothing on a box with no update-motd.d.
func TestEnsureBanner(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "60-agentbox")
	for i := range 2 {
		if err := ensureBanner(dir); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		fi, err := os.Stat(p)
		if err != nil || string(b) != bannerScript || fi.Mode().Perm() != 0o755 {
			t.Fatalf("run %d: %v %q", i, err, b)
		}
		os.WriteFile(p, []byte("#!/bin/sh\necho hi\n"), 0o644)
	}
	if !strings.Contains(bannerScript, "exec /var/lib/agentbox/current/bin/agentbox status --banner\n") || strings.Contains(bannerScript, hookPrefix) {
		t.Errorf("banner script: %q", bannerScript)
	}
	issue := filepath.Join(dir, "issue") // what the release check wrote for the PC's screen, if it did (#1167)
	s := strings.NewReplacer("/run/issue.d/agentbox-release.issue", issue, "/var/lib/agentbox/current/bin/agentbox status --banner", "echo rest").Replace(bannerScript)
	for _, want := range []string{"rest\n", "agentbox did not start.\nrest\n"} {
		if out, err := exec.Command("sh", "-c", s).CombinedOutput(); err != nil || string(out) != want {
			t.Errorf("a login shows %q (%v), want %q", out, err, want)
		}
		os.WriteFile(issue, []byte("agentbox did not start.\n"), 0o644)
	}
	none := filepath.Join(dir, "none")
	if err := ensureBanner(none); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(none); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a box with no update-motd.d got one: %v", err)
	}
}

// #949: reconcile puts agentbox on PATH at every boot. No link, a link to another target and the right one all end as the
// right one, with nothing in the journal. Anything else of that name is not agentbox's: it keeps its bytes, and the
// journal says so. ensurePath returns nothing, so the boot goes on.
func TestEnsurePath(t *testing.T) {
	var journal bytes.Buffer
	log.SetOutput(&journal)
	defer log.SetOutput(os.Stderr)
	dir := t.TempDir()
	link, target := filepath.Join(dir, "agentbox"), filepath.Join(dir, "current", "bin", "agentbox")
	right := func(from string) {
		t.Helper()
		ensurePath(link, target)
		if got, err := os.Readlink(link); err != nil || got != target || journal.Len() != 0 {
			t.Errorf("%s ends as %q, %v; the journal has %q", from, got, err, journal.String())
		}
	}
	put := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	right("no link")
	right("the right link")
	put(os.Remove(link))
	put(os.Symlink("/opt/old/agentbox", link))
	right("a link to another target")

	put(os.Remove(link))
	put(os.WriteFile(link, []byte("#!/bin/sh\n"), 0o755))
	ensurePath(link, target)
	if b, err := os.ReadFile(link); err != nil || string(b) != "#!/bin/sh\n" || !strings.Contains(journal.String(), link) {
		t.Errorf("a plain file now holds %q, %v; the journal has %q", b, err, journal.String())
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("a plain file is now %v, %v", fi, err)
	}
	journal.Reset()
	ensurePath(filepath.Join(dir, "none", "agentbox"), target)
	if journal.Len() == 0 {
		t.Error("no dir for the link, and nothing in the journal")
	}
}

// #736: rootd's sandbox, pinned. Its ReadWritePaths may gain only /run/agentbox-apps (the app sockets), with or without
// systemd's - prefix, and keeps /srv, where it makes each app's data store (#746); every other sandbox line stays as it
// is, and [Service] gains no key but ExecStopPost=, whose one line TestRootdRefusalStopsSockets runs (#814), and the
// two of its memory limit (#914).
func TestRootdUnitSandbox(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-rootd.service"))
	if err != nil {
		t.Fatal(err)
	}
	if err := rootdSandbox(string(u)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		old, new string
		ok       bool
	}{
		"loses /run/agentbox-apps":     {"/run/user /srv -/run/agentbox-apps\n", "/run/user /srv\n", true},
		"loses /srv":                   {"/run/user /srv -/run/agentbox-apps\n", "/run/user -/run/agentbox-apps\n", false}, // the app stores (#746)
		"gains /etc":                   {"/run/user /srv -/run/agentbox-apps\n", "/run/user /srv -/run/agentbox-apps /etc\n", false},
		"gains /srv/x":                 {"/run/user /srv -/run/agentbox-apps\n", "/run/user /srv -/run/agentbox-apps /srv/x\n", false},
		"gains /run/agentbox-apps/x":   {"/run/user /srv -/run/agentbox-apps\n", "/run/user /srv -/run/agentbox-apps /run/agentbox-apps/x\n", false},
		"a second ReadWritePaths line": {"PrivateTmp=yes\n", "PrivateTmp=yes\nReadWritePaths=/boot\n", false},
		"a new BindPaths line":         {"PrivateTmp=yes\n", "PrivateTmp=yes\nBindPaths=/bootpart\n", false},
		"a new [Unit] line":            {"JobRunningTimeoutSec=3min\n", "JobRunningTimeoutSec=3min\nConditionPathExists=/var/lib/agentbox\n", true},
		"loses NoNewPrivileges":        {"NoNewPrivileges=yes\n", "", false},
		"ProtectSystem full":           {"ProtectSystem=strict\n", "ProtectSystem=full\n", false},
		"AF_INET too":                  {"RestrictAddressFamilies=AF_UNIX AF_NETLINK\n", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET\n", false},
		"loses LimitDATA":              {"LimitDATA=2G\n", "", false},
		"gains MemoryMax":              {"LimitDATA=2G\n", "LimitDATA=2G\nMemoryMax=2G\n", false}, // btrfs can go read-only at it (§4.1)
	} {
		if !strings.Contains(string(u), c.old) {
			t.Fatalf("%s: no %q", name, c.old)
		}
		if err := rootdSandbox(strings.Replace(string(u), c.old, c.new, 1)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// #750: the proxy's sandbox, pinned. It writes its run dir, the module cache and, for the apps' egress sockets,
// /run/agentbox-apps, whose "-" keeps a box with no such dir up; every other sandbox line stays as it is, and [Service]
// gains no key.
func TestProxyUnitSandbox(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-proxy.service"))
	if err != nil {
		t.Fatal(err)
	}
	if err := proxySandbox(string(u)); err != nil {
		t.Fatal(err)
	}
	const rw = "ReadWritePaths=/run/agentbox-proxy -/var/lib/agentbox/data/cache -/run/agentbox-apps\n"
	for name, c := range map[string]struct {
		old, new string
		ok       bool
	}{
		"loses /run/agentbox-apps":     {rw, "ReadWritePaths=/run/agentbox-proxy -/var/lib/agentbox/data/cache\n", false},
		"needs /run/agentbox-apps":     {rw, strings.Replace(rw, "-/run/agentbox-apps", "/run/agentbox-apps", 1), false},
		"loses the cache":              {rw, "ReadWritePaths=/run/agentbox-proxy -/run/agentbox-apps\n", false},
		"gains control":                {rw, strings.Replace(rw, "\n", " /var/lib/agentbox/control\n", 1), false},
		"gains /srv":                   {rw, strings.Replace(rw, "\n", " -/srv\n", 1), false},
		"a second ReadWritePaths line": {rw, rw + "ReadWritePaths=/srv\n", false},
		"a new BindPaths line":         {rw, rw + "BindPaths=/srv\n", false},
		"a new [Unit] line":            {"StartLimitIntervalSec=0\n", "StartLimitIntervalSec=0\nConditionPathExists=/var/lib/agentbox\n", true},
		"loses NoNewPrivileges":        {"NoNewPrivileges=yes\n", "", false},
		"ProtectSystem full":           {"ProtectSystem=strict\n", "ProtectSystem=full\n", false},
		"UMask 0077":                   {"UMask=0117\n", "UMask=0077\n", false},
		"AF_NETLINK too":               {"AF_INET AF_INET6\n", "AF_INET AF_INET6 AF_NETLINK\n", false},
		"DNS of its own":               {"InaccessiblePaths=/run/systemd/resolve /run/dbus/system_bus_socket\n", "", false},
		"a capability":                 {"CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_NET_ADMIN\n", false},
		"an ambient capability":        {"CapabilityBoundingSet=\n", "CapabilityBoundingSet=\nAmbientCapabilities=CAP_CHOWN\n", false},
	} {
		if !strings.Contains(string(u), c.old) {
			t.Fatalf("%s: no %q", name, c.old)
		}
		if err := proxySandbox(strings.Replace(string(u), c.old, c.new, 1)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// proxySandbox checks agentbox-proxy.service against its pin.
func proxySandbox(unit string) error {
	return onlyPinned(unit, "User=agentbox-proxy", "Group=agentbox-proxy", "UMask=0117", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"InaccessiblePaths=/run/systemd/resolve /run/dbus/system_bus_socket", "ProtectSystem=strict", "ProtectHome=yes",
		"ReadWritePaths=/run/agentbox-proxy -/var/lib/agentbox/data/cache -/run/agentbox-apps", "PrivateTmp=disconnected", "NoNewPrivileges=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallFilter=~@aio", "SystemCallFilter=seccomp",
		"SystemCallArchitectures=native", "CapabilityBoundingSet=")
}

// #950: agentboxd's sandbox, pinned. It writes the tasks' socket dirs and the directories of its two databases, and has
// 512 MiB of memory; every other sandbox line stays as it is, and [Service] gains no key.
func TestAgentboxdUnitSandbox(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentboxd.service"))
	if err != nil {
		t.Fatal(err)
	}
	if err := agentboxdSandbox(string(u)); err != nil {
		t.Fatal(err)
	}
	const rw = "ReadWritePaths=/run/agentbox-gate /var/lib/agentbox/state /var/lib/agentbox/memory\n"
	for name, c := range map[string]struct {
		old, new string
		ok       bool
	}{
		"loses state/":                 {rw, "ReadWritePaths=/run/agentbox-gate /var/lib/agentbox/memory\n", false},
		"loses memory/":                {rw, "ReadWritePaths=/run/agentbox-gate /var/lib/agentbox/state\n", false},
		"all of /var/lib/agentbox":     {rw, "ReadWritePaths=/run/agentbox-gate /var/lib/agentbox\n", false},
		"a second ReadWritePaths line": {rw, rw + "ReadWritePaths=/srv\n", false},
		"the same line twice":          {rw, rw + rw, false},
		"a new BindPaths line":         {rw, rw + "BindPaths=/srv\n", false},
		"a new [Unit] line":            {"StartLimitIntervalSec=0\n", "StartLimitIntervalSec=0\nConditionPathExists=/var/lib/agentbox\n", true},
		"MemoryMax 1G":                 {"MemoryMax=512M\n", "MemoryMax=1G\n", false},
		"loses MemoryMax":              {"MemoryMax=512M\n", "", false},
		"the host's network":           {"PrivateNetwork=yes\n", "", false},
		"AF_INET too":                  {"RestrictAddressFamilies=AF_UNIX\n", "RestrictAddressFamilies=AF_UNIX AF_INET\n", false},
		"ProtectSystem full":           {"ProtectSystem=strict\n", "ProtectSystem=full\n", false},
		"a capability":                 {"CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_CHOWN\n", false},
	} {
		if !strings.Contains(string(u), c.old) {
			t.Fatalf("%s: no %q", name, c.old)
		}
		if err := agentboxdSandbox(strings.Replace(string(u), c.old, c.new, 1)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// agentboxdSandbox checks agentboxd.service against its pin.
func agentboxdSandbox(unit string) error {
	return onlyPinned(unit, "User=agentbox", "Group=agentbox", "UMask=0117", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
		"ProtectSystem=strict", "ProtectHome=yes", "ReadWritePaths=/run/agentbox-gate /var/lib/agentbox/state /var/lib/agentbox/memory",
		"PrivateTmp=disconnected", "NoNewPrivileges=yes", "MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service",
		"SystemCallFilter=~@aio", "SystemCallFilter=seccomp", "SystemCallArchitectures=native", "CapabilityBoundingSet=", "MemoryMax=512M")
}

// onlyPinned checks unit's [Service] section against pinned: each of those lines as it is, and no key but those and the
// ones that say how it runs.
func onlyPinned(unit string, pinned ...string) error {
	other := []string{"Type", "NotifyAccess", "ExecStart", "Sockets", "Restart", "RestartPreventExitStatus", "RestartSec"}
	_, service, _ := strings.Cut(unit, "\n[Service]\n")
	service, _, _ = strings.Cut(service, "\n[")
	var got []string
	for l := range strings.Lines(service) {
		l = strings.TrimSpace(l)
		if k, _, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") && !slices.Contains(other, k) {
			got = append(got, l)
		}
	}
	for _, l := range pinned {
		if !slices.Contains(got, l) {
			return errors.New("no " + l + " line")
		}
	}
	if len(got) != len(pinned) {
		return fmt.Errorf("[Service] has %q, the pin %q", got, pinned)
	}
	return nil
}

// rootdSandbox checks agentbox-rootd.service's sandbox lines against the pin.
func rootdSandbox(unit string) error {
	base := []string{"/var/lib/agentbox", "/run/agentbox-gate", "/run/agentbox-proxy", "/run/agentbox-keys", "/run/agentbox-git", "/run/agentbox-witness", "/run/user",
		"/srv"}
	pinned := []string{"UMask=0077", "CoredumpFilter=elf-headers", "RestrictAddressFamilies=AF_UNIX AF_NETLINK", "InaccessiblePaths=/home /root",
		"ProtectKernelModules=yes", "ProtectSystem=strict", "PrivateTmp=yes", "NoNewPrivileges=yes", "MemoryDenyWriteExecute=yes",
		"SystemCallFilter=@system-service", "SystemCallFilter=~@aio", "SystemCallFilter=mknodat", "SystemCallArchitectures=native",
		"LimitDATA=2G", "Environment=GOMEMLIMIT=1536MiB"}
	var rw [][]string
	lines := strings.Split(unit, "\n")
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "ReadWritePaths="); ok {
			rw = append(rw, strings.Fields(v))
		}
	}
	if len(rw) != 1 {
		return errors.New("not one ReadWritePaths= line")
	}
	for _, p := range rw[0] {
		if !slices.Contains(base, p) && !slices.Contains([]string{"/srv", "/run/agentbox-apps"}, strings.TrimPrefix(p, "-")) {
			return errors.New("ReadWritePaths gains " + p)
		}
	}
	for _, p := range base {
		if !slices.Contains(rw[0], p) {
			return errors.New("ReadWritePaths loses " + p)
		}
	}
	for _, l := range pinned {
		if !slices.Contains(lines, l) {
			return errors.New("no " + l + " line")
		}
	}
	// the [Service] keys the unit has today that are not pinned lines: a new key, BindPaths= say, could widen what rootd
	// may write, so it fails the pin until the pin names it
	other := []string{"Type", "NotifyAccess", "ExecStart", "Sockets", "RestartMode", "Restart", "RestartPreventExitStatus", "ExecStopPost",
		"RestartSec", "TimeoutStopSec", "KillMode", "ReadWritePaths"}
	service := false
	for _, l := range lines {
		k, _, isKey := strings.Cut(l, "=")
		pin := slices.ContainsFunc(pinned, func(p string) bool { return strings.HasPrefix(p, k+"=") })
		switch {
		case strings.HasPrefix(l, "["):
			service = l == "[Service]"
		case pin && !slices.Contains(pinned, l):
			return errors.New("a changed " + k + " line: " + l)
		case service && isKey && !pin && !slices.Contains(other, k) && !strings.HasPrefix(l, "#"):
			return errors.New("a new " + k + " line: " + l)
		}
	}
	return nil
}
