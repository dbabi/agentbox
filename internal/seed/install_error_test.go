package seed

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// installErrors takes the error command and its script out of c's rendered seed. The function it returns runs the command
// under dash, as subiquity's server does in the live installer, on a journal with those start and finish events and that
// log, and returns what the consoles show. The fake journalctl answers the script's own calls only, with this process as
// the server, so a wrong $PPID finds nothing, and the log is there only after a sync.
func installErrors(t *testing.T, c *Config) func(start, finish, log string) string {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	file := regexp.MustCompile(`(?m)^  - \{path: (\S+), content: (".*")\}$`).FindSubmatch(out)
	command := regexp.MustCompile(`(?m)^  error-commands:\n    - timeout [0-9]+ (sh .*)\n  [a-z]`).FindSubmatch(out) // macOS has no timeout
	if file == nil || command == nil {
		t.Fatal("the seed lacks the script, or the one command that runs it")
	}
	var script string
	if err := json.Unmarshal(file[2], &script); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, journal := filepath.Join(dir, "install-error"), "-q -b -o cat --no-pager -t subiquity_"
	for name, body := range map[string]string{"install-error": script, "journalctl": fmt.Sprintf(`#!/bin/sh
cd "${0%%/*}" && case "$*" in
--sync) mv unsynced log ;;
"%[1]sevent.%[2]d SUBIQUITY_EVENT_TYPE=start") cat start ;;
"%[1]sevent.%[2]d SUBIQUITY_EVENT_TYPE=finish") cat finish ;;
"%[1]slog.%[2]d") cat log ;;
*) echo "journalctl $*: not a call the test knows" >&2 ;;
esac
`, journal, os.Getpid())} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return func(start, finish, log string) string {
		t.Helper()
		for name, s := range map[string]string{"start": start, "finish": finish, "unsynced": log} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		x := exec.Command(dash, "-c", strings.Replace(string(command[1]), string(file[1]), path, 1))
		x.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		b, err := x.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		// whatever the log holds: at most ten lines of printable ASCII, under 3 KB
		if !regexp.MustCompile(`^(agentbox: [ -~]+\n){1,10}$`).Match(b) || len(b) > 3000 {
			t.Errorf("not safe for a console, %d bytes: %.4000q", len(b), b)
		}
		return string(b)
	}
}

const (
	failedAt   = "agentbox: the install failed"
	again      = "agentbox: a package download failed; start the install again\n"
	notShown   = "(not shown here: see journalctl -b)"
	deb        = "http://archive.ubuntu.com/ubuntu/pool/main/b/btrfs-progs/btrfs-progs_6.17.1-1build1_arm64.deb"
	inRelease  = "http://security.ubuntu.com/ubuntu/dists/resolute-security/InRelease"
	readsLists = "Reading package lists...\nBuilding dependency tree...\nReading state information...\n"
	gets       = "Get:1 http://archive.ubuntu.com/ubuntu resolute/main arm64 btrfs-progs arm64 6.17.1-1build1 [1025 kB]\n"
	someFiles  = "E: Some files failed to download"
	someIndex  = "Some index files failed to download. They have been ignored, or old ones used instead."
)

// TestInstallErrorApt: the console shows the errors of the last apt run, in apt's own words, and asks for another install
// only where one of them is a failed download. The lines come from apt 3.2.1 in Ubuntu 26.04, with an archive that
// was cut off, answered with errors or sent other bytes, and from installs that failed.
func TestInstallErrorApt(t *testing.T) {
	show := installErrors(t, validConfig(t, EncNone, "uefi"))
	apt := func(lines ...string) string {
		return failedAt + "\nagentbox: apt: " + strings.Join(lines, "\nagentbox: apt: ") + "\n"
	}
	for _, why := range []string{
		"Connection failed [IP: 10.0.2.2 8100]",
		"Connection timed out [IP: 91.189.91.81 80]",
		"Error reading from server. Remote end closed connection [IP: 2620:2d:4000:1::101 80]",
		"Error reading from server - read (104: Connection reset by peer) [IP: 91.189.91.81 80]",
		"Could not wait for server fd - select (11: Resource temporarily unavailable) [IP: 91.189.91.81 80]",
		"Unable to connect to archive.ubuntu.com:http:",
		"Unable to connect to 127.0.0.1:7890:",
		"Could not connect to archive.ubuntu.com:80 (91.189.91.81), connection timed out",
		"Cannot initiate the connection to archive.ubuntu.com:80 (2620:2d:4000:1::101). - connect (101: Network is unreachable)",
		"Could not resolve 'archive.ubuntu.com'",
		"Temporary failure resolving 'archive.ubuntu.com'",
		"404  Not Found [IP: 91.189.91.81 80]",
		"500  Internal Server Error [IP: 91.189.91.81 80]",
		"502  Bad Gateway [IP: 91.189.91.81 80]",
		"503  Backend fetch failed [IP: 91.189.91.81 80]",
		"Hash Sum mismatch",
		"File has unexpected size (25836 != 51672). Mirror sync in progress? [IP: 91.189.91.81 80]",
		"File has unexpected size (1 != 2). Mirror sync in progress? File has unexpected size (1 != 2). Mirror sync in progress? [IP: 91.189.91.81 80]",
		"Clearsigned file isn't valid, got 'NOSPLIT' (does the network require authentication?)",
	} {
		e := "E: Failed to fetch " + deb + "  " + why
		if got, want := show("", "", readsLists+gets+e+"\n   Hashes of expected file:\n"+someFiles+"\n"), apt(e, someFiles)+again; got != want {
			t.Errorf("got:\n%swant:\n%s", got, want)
		}
	}
	failed := "E: Failed to fetch " + deb + "  Connection failed\n" + someFiles + "\n"
	stale := "Err:1 http://security.ubuntu.com/ubuntu resolute-security InRelease\n" + readsLists +
		"W: Failed to fetch " + inRelease + "  Connection failed\nW: " + someIndex + "\n"
	var many, last []string
	for i := range 12 {
		many = append(many, fmt.Sprintf("E: Failed to fetch http://archive.ubuntu.com/ubuntu/pool/main/p/p/p_%d_arm64.deb  Connection failed", i))
	}
	last = many[4:]
	dpkg, noSuch := "E: Sub-process /usr/bin/dpkg returned an error code (1)", "E: Unable to locate package agentbox-no-such-package"
	clock := "E: Release file for " + inRelease + " is not valid yet (invalid for another 6min 55s). Updates for this repository will not be applied."
	for _, tc := range []struct{ name, log, want string }{
		{"no apt ran", "curtin: Installation started. (23.1.1)\nmkfs.btrfs: error\n", failedAt + "\n"},
		{"an index's digest is left out", gets + readsLists + "E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/resolute/main/binary-arm64/by-hash/SHA256/" + testSHA + "  Hash Sum mismatch\nE: " + someIndex + "\n",
			apt("E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/resolute/main/binary-arm64/by-hash/...  Hash Sum mismatch", "E: "+someIndex) + again},
		{"files of an index that apt gives no reason for", gets + readsLists + "E: Failed to fetch " + inRelease + "  Hash Sum mismatch\nE: Failed to fetch " + strings.Replace(inRelease, "InRelease", "main/i18n/Translation-en", 1) + "  \n",
			apt("E: Failed to fetch "+inRelease+"  Hash Sum mismatch") + again},
		{"a package that an index apt couldn't fetch may name", stale + readsLists + noSuch + "\n",
			apt("W: Failed to fetch "+inRelease+"  Connection failed", "W: "+someIndex, noSuch) + again},
		{"a package that no index names", gets + readsLists + noSuch + "\n", apt(noSuch)},
		{"a package that no index names, after apt fetched the index it couldn't before", stale + gets + readsLists + noSuch + "\n", apt(noSuch)},
		{"an index apt couldn't fetch, then a good run", stale + readsLists + gets, failedAt + "\n"},
		{"dpkg", gets + readsLists + dpkg + "\n", apt(dpkg)},
		{"a download that worked when apt tried again", failed + readsLists + gets, failedAt + "\n"},
		{"a download that worked when apt tried again, then dpkg", failed + readsLists + gets + dpkg + "\n", apt(dpkg)},
		{"a failed download, then an apt run that needed none", failed + readsLists, failedAt + "\n"},
		{"the box's clock is wrong", gets + readsLists + clock + "\n", apt(clock)},
		{"a server's own text", gets + "E: Failed to fetch " + deb + "  503  \x1b[2J\x1b[31mred agentbox: a package download failed [IP: 127.0.0.1 7891]\n" + dpkg + "\n",
			apt("E: Failed to fetch "+deb+"  "+notShown, dpkg) + again},
		{"text after a line's end", "E: Some packages could not be authenticated\r\nE: Unable to locate package x; agentbox: a package download failed\n", apt("E: " + notShown)},
		{"more lines than fit", gets + strings.Join(many, "\n") + "\n", apt(last...) + again},
		{"a line that doesn't end", "E: " + strings.Repeat("a", 100_000) + "\n", apt("E: " + notShown)},
		{"a URL that doesn't end", "E: Failed to fetch http://archive.ubuntu.com" + strings.Repeat("/a", 50_000) + "  Nothing\n",
			apt("E: Failed to fetch http://archive.ubuntu.com"+strings.Repeat("/a", 138)) + again},
	} {
		if got := show("", "", tc.log); got != tc.want {
			t.Errorf("%s: got:\n%.2000swant:\n%s", tc.name, got, tc.want)
		}
	}
}

// TestInstallErrorStep: the step is the one that failed, from the events of installs that did. Curtin ends a step that
// fails with the text it began with, subiquity with the exception's.
func TestInstallErrorStep(t *testing.T) {
	show := installErrors(t, validConfig(t, EncNone, "uefi"))
	const (
		install = "subiquity/Install/install"
		curtin  = "  " + install + "/curtin_install/run_curtin_step"
		disks   = curtin + "/cmd-install/stage-partitioning/builtin/cmd-block-meta"
		hooks   = curtin + "/cmd-install/stage-curthooks/builtin/cmd-curthooks"
		apt     = "  " + install + "/postinstall/restore_apt_config"
		crash   = " subiquity/ErrorReporter/1797407012.370378733.install_fail/add_info: "
	)
	for _, tc := range []struct{ name, start, finish, want string }{
		{"no event", "", "", ""},
		{"the kernel", install + ": \n" + curtin + ": executing curtin install extract step\n" + curtin + ": executing curtin install curthooks step\n" +
			curtin + "/cmd-install: curtin command install\n" + hooks + ": curtin command curthooks\n" +
			hooks + "/configuring-iscsi-service: configuring iscsi service\n" + hooks + "/installing-kernel: installing kernel\n" + crash + "\n",
			curtin + ": executing curtin install extract step\n" + hooks + "/configuring-iscsi-service: configuring iscsi service\n" +
				hooks + "/installing-kernel: installing kernel\n" + curtin + ": \n" + install + ": \n" + curtin + "/cmd-install: curtin command install\n" + crash + "written to /var/crash/x.crash\n",
			strings.TrimSpace(hooks) + "/installing-kernel"},
		{"a package that curtin needs, which it installs under no name of its own", install + ": \n" + curtin + ": executing curtin install curthooks step\n" + curtin + "/cmd-install: curtin command install\n" +
			hooks + ": curtin command curthooks\n" + hooks + "/installing-missing-packages: installing missing packages\n" + hooks + "/: Installing packages on target system: ['efibootmgr']\n" + crash + "\n",
			hooks + "/: Installing packages on target system: ['efibootmgr']\n" + hooks + "/installing-missing-packages: installing missing packages\n" +
				curtin + ": \n" + install + ": \n" + curtin + "/cmd-install: curtin command install\n" + crash + "written to /var/crash/x.crash\n",
			strings.TrimSpace(hooks) + "/installing-missing-packages"},
		{"the disk, which has no name either and comes after a step that has", install + ": \n" + curtin + ": executing curtin install partitioning step\n" + disks + ": curtin command block-meta\n" +
			disks + "/clear-holders: removing previous storage devices\n" + disks + "/: configuring disk: d0\n",
			disks + "/clear-holders: removing previous storage devices\n" + disks + "/: configuring disk: d0\n" + disks + ": curtin command block-meta\n" + curtin + ": \n" + install + ": \n",
			strings.TrimSpace(disks) + "/"},
		{"apt-get update after the security updates", install + ": \n" + apt + ": restoring apt configuration\n" + apt + "/cmd-in-target: curtin command in-target\n" + crash + "\n",
			apt + ": Command '['systemd-run', '--wait']' returned non-zero exit status 100.\n" + install + ": Command '['systemd-run', '--wait']' returned non-zero exit status 100.\n" + apt + "/cmd-in-target: curtin command in-target\n",
			strings.TrimSpace(apt) + "/cmd-in-target"},
		{"an early command", "subiquity/Early/run: \n subiquity/Early/run/command_0: if [ -e /x ]; then exit 1; fi\n",
			" subiquity/Early/run/command_0: Command '['sh', '-c']' returned non-zero exit status 1.\nsubiquity/Early/run: \n",
			"subiquity/Early/run/command_0"},
		{"a name that is no step", " subiquity/Early/run;reboot: x\n subiquity/Early/run\x1b[2J: x\n", " subiquity/Early/run;reboot: y\n subiquity/Early/run\x1b[2J: y\n", ""},
		{"a long name", " subiquity/" + strings.Repeat("a/", 5000) + ": x\n", " subiquity/" + strings.Repeat("a/", 5000) + ": y\n", "subiquity/" + strings.Repeat("a/", 95)},
	} {
		want := failedAt
		if tc.want != "" {
			want += " at " + tc.want
		}
		if got := show(tc.start, tc.finish, ""); got != want+"\n" {
			t.Errorf("%s: got:\n%.2000swant:\n%s", tc.name, got, want)
		}
	}
}

// TestInstallErrorSecrets puts the LUKS key, which is the recovery key, a typed passphrase, the password hash and each key
// of the seed in the installer's log and events: alone on a line, and in every place where a line that the console shows
// has text of its own. Then it logs the whole seed. No piece of them comes out.
func TestInstallErrorSecrets(t *testing.T) {
	c := validConfig(t, EncTPM2Tang, "uefi")
	secrets := []string{"840275193648201957364820193746582019374650192837", "84027519364820195736", "correct horse battery staple", "Correct horse battery staple",
		c.AdminPasswordHash, "$6$rounds=100000$gatesalt$" + strings.Repeat("aB3./", 17) + "1", c.SSHKeys[0], strings.Fields(c.SSHKeys[0])[1],
		c.MinisignPubKey, c.ReleaseSHA256, c.TangThp, strings.Split(string(c.RecoveryPubPEM), "\n")[1]}
	fetch, unsafe := "E: Failed to fetch "+deb+"  ", "Updates for this repository will not be applied."
	forms := []string{"%s", "%s\r", "+ printf %%s %s", someFiles + "\x00%s", "E: %s", "E: %s " + someFiles, "E: %s: No such file or directory", "E: Unable to locate package %s",
		"E: Package '%s' has no installation candidate", "E: Sub-process /usr/bin/dpkg returned an error code (%s)", "E: Failed to fetch %s",
		"E: Failed to fetch http://%s/ubuntu/x.deb  404  Not Found", "E: Failed to fetch http://x:%s@archive.ubuntu.com/x.deb  404  Not Found",
		"E: Failed to fetch http://archive.ubuntu.com:%s/x.deb  404  Not Found", "E: Failed to fetch http://archive.ubuntu.com/x/%s/x.deb  404  Not Found",
		"E: Failed to fetch http://archive.ubuntu.com/x/%s  why", "E: Failed to fetch http://archive.ubuntu.com/x.deb?%s  404  Not Found",
		"E: Failed to fetch http://archive.ubuntu.com/by-hash/SHA256/%s  Hash Sum mismatch",
		fetch + "%s", fetch + "503  %s", fetch + "404  Not Found %s", fetch + "Connection failed [IP: %s 80]", fetch + "Connection failed [IP: 10.0.2.2 %s]",
		fetch + "Connection failed - connect (%s: Network is unreachable)", fetch + "Connection failed - connect (101: %s)", fetch + "Connection failed - %s (101: Network is unreachable)",
		fetch + "Unable to connect to %s:http:", fetch + "Could not connect to archive.ubuntu.com:%s (10.0.2.2).", fetch + "Could not connect to archive.ubuntu.com:80 (%s).",
		fetch + "Could not resolve '%s'", fetch + "File has unexpected size (%s != 1). Mirror sync in progress?", fetch + "File has unexpected size (1 != %s). Mirror sync in progress?",
		"E: The repository 'http://archive.ubuntu.com/%s resolute Release' is not signed.", "E: The repository 'http://archive.ubuntu.com/ubuntu %s Release' is not signed.",
		"E: Release file for http://archive.ubuntu.com/%s is not valid yet (invalid for another 1s). " + unsafe, "E: Release file for " + inRelease + " is expired (invalid since %s). " + unsafe}
	events := []string{"%s", "subiquity/%s: x", " subiquity/Early/%s: x", " subiquity/Early/%s/command_0: x", " subiquity/Early/run/command_0: %s", " subiquity/Early/%s"}
	show := installErrors(t, c)
	for _, s := range secrets {
		for i := 0; i < len(forms); i += 3 { // each line once as an error and once as a warning, no more than the console shows
			log := "W: Failed to fetch " + inRelease + "  Connection failed\n"
			for _, f := range forms[i:min(i+3, len(forms))] {
				line := fmt.Sprintf(f, s) + "\n"
				log += strings.Replace(line, "E: ", "W: ", 1) + line
			}
			event := fmt.Sprintf(events[i/3%len(events)], s) + "\n"
			got := show(event, strings.Replace(event, ": x", ": y", 1), log+someFiles+"\n")
			for j := range len(s) - 9 {
				if strings.Contains(got, s[j:j+10]) {
					t.Errorf("%q is on the console, from the log\n%sand the event\n%s\nit shows\n%s", s, log, event, got)
					break
				}
			}
		}
	}
	for _, enc := range []string{EncNone, EncTPM2, EncTPM2Tang} {
		seed, err := Render(validConfig(t, enc, "uefi"))
		if err != nil {
			t.Fatal(err)
		}
		lines := "\n" + string(seed)
		log := lines + strings.ReplaceAll(lines, "\n", "\nW: ") + strings.ReplaceAll(lines, "\n", "\nE: ")
		if got, want := show(log, log, log), failedAt+"\nagentbox: apt: E: "+notShown+"\n"; got != want {
			t.Errorf("%s: got:\n%swant:\n%s", enc, got, want)
		}
	}
}
