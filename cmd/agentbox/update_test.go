package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
)

// newUpdateBox is a stand-in box that runs agentbox 0.3.0, healthy, with no task, for a program of release 0.4.0. Its dir has
// the files that the stand-ins read and write: minisign first empties the file that swap names, prints the file says, and exits
// with code-minisign; systemd-run writes argv and group, and exits with code-systemd-run. said is what updateUnit has said, by
// call, the last of it once journalSync has run.
func newUpdateBox(t *testing.T) (dir string, said *[]string) {
	t.Helper()
	dir = t.TempDir()
	put := func(name, text string, mode os.FileMode) {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755), os.WriteFile(filepath.Join(dir, name), []byte(text), mode)); err != nil {
			t.Fatal(err)
		}
	}
	put("bin/minisign", "#!/bin/sh\n[ ! -e \"$BOX/swap\" ] || : > \"$(cat \"$BOX/swap\")\"\n[ \"$1 $3 $4\" = '-QVm -P RWkey' ] && [ -s \"$2\" ] && [ -s \"$2.minisig\" ] || exit 9\ncat \"$BOX/says\"; exit \"$(cat \"$BOX/code-minisign\")\"\n", 0o755)
	put("bin/systemd-run", "#!/bin/sh\necho \"$*\" > \"$BOX/argv\"; ps -o pgid= -p $$ > \"$BOX/group\"; exit \"$(cat \"$BOX/code-systemd-run\")\"\n", 0o755)
	put("code-minisign", "0", 0o644)
	put("code-systemd-run", "0", 0o644)
	put("says", "agentbox 0.4.0\n", 0o644)
	put("env", "AGENTBOX_RELEASE_URL=https://releases.example.com/ab.tgz\n#AGENTBOX_MINISIGN_PUBKEY=RWold\nAGENTBOX_MINISIGN_PUBKEY=RWkey\n", 0o644)
	put("done", "", 0o644)
	if err := os.Symlink("releases/0.3.0", filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BOX", dir)
	t.Setenv("PATH", filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
	box, ab, ver, dirs, env, cur := updateBox, applyBox, version, updateDirs, firstbootEnv, currentLink
	first, al, db, sock, ctl, jo, sy, po := firstbootDone, alertDir, alertDB, alertSock, systemctl, unitJournal, journalSync, osPoll
	ad, ga, st, re, ni := gens.AfterDelete, gens.Alert, gens.Settled, gens.Record, notInstalled
	t.Cleanup(func() {
		updateBox, applyBox, version, updateDirs, firstbootEnv, currentLink = box, ab, ver, dirs, env, cur
		firstbootDone, alertDir, alertDB, alertSock, systemctl, unitJournal, journalSync, osPoll = first, al, db, sock, ctl, jo, sy, po
		gens.AfterDelete, gens.Alert, gens.Settled, gens.Record, notInstalled = ad, ga, st, re, ni
	})
	version, updateDirs, firstbootEnv, currentLink = "0.4.0", filepath.Join(dir, "update-"), filepath.Join(dir, "env"), filepath.Join(dir, "current")
	firstbootDone, alertDir, alertDB, alertSock, osPoll = filepath.Join(dir, "done"), filepath.Join(dir, "alerts"), filepath.Join(dir, "rootd.db"), filepath.Join(dir, "no.sock"), time.Millisecond
	updateBox.root = func() bool { return true }
	updateBox.budgets, updateBox.policy = filepath.Join(dir, "budgets.toml"), filepath.Join(dir, "policy/custom.cedar")
	updateBox.ready = func(from string) error {
		if from != "0.3.0" {
			t.Errorf("asked whether the data is %q's", from)
		}
		return nil
	}
	updateBox.before = func(string) (rootd.UpdateState, error) { return rootd.UpdateState{LastGen: 7}, nil }
	systemctl = func(...string) ([]byte, error) { return nil, errors.New("exit status 3") } // no update is under way
	said = &[]string{"os: an earlier update\n"}
	synced := false
	unitJournal = func(unit, cursor string) ([]byte, error) {
		if unit != updateUnit || filepath.Dir(cursor) == dir {
			t.Errorf("the journal of %q from %q", unit, cursor)
		}
		if len(*said) == 0 || len(*said) == 1 && !synced {
			return nil, nil
		}
		s := (*said)[0]
		*said = (*said)[1:]
		return []byte(s), nil
	}
	journalSync = func() { synced = true }
	return dir, said
}

// folders are the updates' folders that are there.
func folders(t *testing.T) []string {
	t.Helper()
	all, err := filepath.Glob(updateDirs + "*")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// TestUpdate: agentbox update FILE runs the program that FILE has for this PC, and nothing of it before the signature is good
// and the release is a newer one. Its folder is gone after anything that stops it (#1167).
func TestUpdate(t *testing.T) {
	dir, _ := newUpdateBox(t)
	file := filepath.Join(dir, "agentbox-0.4.0.tgz")
	bin := "bin/linux-" + runtime.GOARCH + "/agentbox"
	var tgz bytes.Buffer
	z := gzip.NewWriter(&tgz)
	w := tar.NewWriter(z)
	for _, name := range []string{bin, "install.sh"} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: 3}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("0.4"))
	}
	if err := errors.Join(w.Close(), z.Close(), os.WriteFile(file, tgz.Bytes(), 0o644), os.WriteFile(file+".minisig", []byte("sig"), 0o644)); err != nil {
		t.Fatal(err)
	}
	// write gives the box's file name text until the row ends
	write := func(name, text string) func() func() {
		return func() func() {
			p := filepath.Join(dir, name)
			old, err := os.ReadFile(p)
			if err == nil {
				err = os.WriteFile(p, []byte(text), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			return func() { os.WriteFile(p, old, 0o644) }
		}
	}
	runs := func(release string) func() func() {
		return func() func() {
			os.Remove(currentLink)
			os.Symlink("releases/"+release, currentLink)
			return func() { os.Remove(currentLink); os.Symlink("releases/0.3.0", currentLink) }
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		set  func() func()
		want string // the new program's words, or what the refusal says
	}{
		{"a newer release", []string{file}, nil, "update apply DIR"},
		{"with no question", []string{file, "--yes"}, nil, "update apply DIR --yes"},
		{"the flag first", []string{"--yes", file}, nil, "update apply DIR --yes"},
		{"from a release candidate", []string{file}, runs("0.4.0-rc1"), "update apply DIR"},
		{"a file that somebody changes meanwhile", []string{file}, func() func() {
			p := filepath.Join(dir, "swap")
			if err := os.WriteFile(p, []byte(file), 0o644); err != nil {
				t.Fatal(err)
			}
			return func() { os.Remove(p); os.WriteFile(file, tgz.Bytes(), 0o644) }
		}, "update apply DIR"},
		{"no file", nil, nil, "update: give one file, the release's agentbox-VERSION.tgz, not 0. Its .minisig is found beside it"},
		{"both files", []string{file, file + ".minisig"}, nil, "not 2. Its .minisig is found beside it"},
		{"not as root", []string{file}, func() func() {
			updateBox.root = func() bool { return false }
			return func() { updateBox.root = func() bool { return true } }
		}, "update: run it on the box as root: sudo agentbox update FILE"},
		{"no such file", []string{file + "x"}, nil, "agentbox-0.4.0.tgzx: no such file or directory: a release is the two files agentbox-VERSION.tgz and agentbox-VERSION.tgz.minisig, in one folder. Nothing has changed"},
		{"no signature beside it", []string{file + ".minisig"}, nil, ".minisig.minisig: no such file or directory: a release is the two files"},
		{"a file that is no release", []string{filepath.Join(dir, "large")}, func() func() {
			p := filepath.Join(dir, "large")
			if err := errors.Join(os.WriteFile(p, nil, 0o644), os.Truncate(p, maxRelease+1)); err != nil {
				t.Fatal(err)
			}
			return func() { os.Remove(p) }
		}, "large has more than 64 MiB"},
		{"no release key", []string{file}, func() func() {
			firstbootEnv += "x"
			return func() { firstbootEnv = strings.TrimSuffix(firstbootEnv, "x") }
		}, "envx: no such file or directory"},
		{"a bad signature, of which minisign -Q says nothing", []string{file}, func() func() {
			a, b := write("says", "")(), write("code-minisign", "1")()
			return func() { a(); b() }
		}, file + " has no good signature by the key in " + firstbootEnv + ": minisign: exit status 1. Nothing has changed"},
		{"a signature by another key", []string{file}, func() func() {
			a, b := write("says", "Signature key id in F is A\nbut the key id in the public key is B\n")(), write("code-minisign", "1")()
			return func() { a(); b() }
		}, ": minisign: Signature key id in F is A but the key id in the public key is B. Nothing has changed"},
		{"a laptop's program", []string{file}, write("says", "agentbox-cli 0.4.0 darwin/arm64\n"), file + ` is "agentbox-cli 0.4.0 darwin/arm64": take agentbox-VERSION.tgz, the box's own file`},
		{"the release that runs", []string{file}, runs("0.4.0"), "this box runs agentbox 0.4.0 already"},
		{"an older release", []string{file}, runs("0.10.0"), "this box runs agentbox 0.10.0, which is not older than 0.4.0: an update can't go back"},
		{"the same release, named otherwise", []string{file}, runs("0.4"), "this box runs agentbox 0.4, which is not older than 0.4.0: an update can't go back"},
		{"a build of one's own", []string{file}, runs("dev"), `it can't be told which is newer, agentbox "dev" on this box or "0.4.0"`},
		{"to a build of one's own", []string{file}, write("says", "agentbox mine\n"), `it can't be told which is newer, agentbox "0.3.0" on this box or "mine"`},
		{"no release runs", []string{file}, func() func() {
			os.Remove(currentLink)
			return func() { os.Symlink("releases/0.3.0", currentLink) }
		}, "current: no such file or directory"},
		{"no archive", []string{file}, write("agentbox-0.4.0.tgz", "0.4"), "tar -xzf " + file + ": exit status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set != nil {
				defer tc.set()()
			}
			ran := ""
			updateBox.exec = func(path string, argv, env []string) error {
				at := folders(t)
				if len(at) != 1 || path != filepath.Join(at[0], bin) || argv[0] != "agentbox" || !slices.Equal(env, os.Environ()) {
					t.Fatalf("runs %q as %q, beside %q", path, argv, at)
				}
				var has []string
				ents, _ := os.ReadDir(at[0])
				for _, e := range ents {
					has = append(has, e.Name())
				}
				info, err := os.Stat(at[0])
				b, _ := os.ReadFile(path)
				if !slices.Equal(has, []string{"bin", "install.sh"}) || string(b) != "0.4" || err != nil || info.Mode().Perm() != 0o700 {
					t.Errorf("the folder has %q, mode %v (%v), and the program %q", has, info.Mode(), err, b)
				}
				ran = strings.ReplaceAll(strings.Join(argv[1:], " "), at[0], "DIR")
				return errors.New("exec format error")
			}
			out, err := stdout(t, func() error { return run(append([]string{"update"}, tc.args...)) })
			if strings.HasPrefix(tc.want, "update apply") {
				if ran != tc.want || string(out) != "Step 1 of 3: checking the release\n" || fmt.Sprint(err) != "update: agentbox 0.4.0 does not start on this PC: exec format error. Nothing has changed" {
					t.Errorf("ran %q, want %q; printed %q, %v", ran, tc.want, out, err)
				}
			} else if ran != "" || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ran %q, %v; want the refusal %q", ran, err, tc.want)
			}
			if at := folders(t); at != nil {
				t.Errorf("left %q", at)
			}
		})
	}
}

// updateFolder is a folder as agentbox update makes it, with an install.sh that runs body.
func updateFolder(t *testing.T, body string) string {
	t.Helper()
	at := updateDirs + "1"
	if err := errors.Join(os.MkdirAll(at, 0o700), os.WriteFile(filepath.Join(at, "install.sh"), []byte(body), 0o600)); err != nil { // no x bit: sh runs it
		t.Fatal(err)
	}
	return at
}

// TestUpdateApply: the new release's program names all that keeps the box from it, asks once, and has a unit of its own
// change the box, whose words it shows. Each way out leaves no folder (#1167).
func TestUpdateApply(t *testing.T) {
	const check = "[ \"$*\" = --check ] || exit 9\n"
	asks := func(from, tasks, warning string) string {
		return "Step 2 of 3: checking the box\n\nThis changes agentbox on this box from " + from + " to 0.4.0.\n\n" +
			"- The new system is built beside the one that runs. That takes a few minutes. Then the box restarts by itself.\n" +
			"- The restart ends every session, and every task that runs then. Now " + tasks + ".\n" +
			"- After it the new release is on trial. For about two minutes the box takes nothing new.\n" +
			"- If all is well then, the box keeps the new release. From there on no way leads back.\n" +
			"- If not, the box restarts once more, within about 15 minutes, with agentbox " + from + " and its data from before.\n\n" + warning +
			"Type yes to update: "
	}
	const step3 = "Step 3 of 3: building the new system beside the one that runs. It takes a few minutes, also if you press Ctrl-C or lose the connection\n"
	state := func(st rootd.UpdateState, err error) func(string) {
		return func(string) { updateBox.before = func(string) (rootd.UpdateState, error) { return st, err } }
	}
	for _, tc := range []struct {
		name, types string
		args        []string
		install     string
		set         func(dir string)
		out         string // "" for only step 2
		err         string // "" for none: then the unit ran
	}{
		{"yes", "yes\n", nil, check, nil, asks("0.3.0", "no task runs", "") + step3, ""},
		{"--yes", "", []string{"--yes"}, check, state(rootd.UpdateState{Tasks: 1}, nil), "Step 2 of 3: checking the box\n" + step3, ""},
		{"no", "no\n", nil, check, state(rootd.UpdateState{Tasks: 1}, nil), asks("0.3.0", "1 task runs", ""), "update: that was not yes, so nothing has changed"},
		{"no answer, on an unhealthy box", "", nil, check, func(dir string) {
			state(rootd.UpdateState{Tasks: 2}, nil)("")
			os.MkdirAll(alertDir, 0o700)
			os.WriteFile(filepath.Join(alertDir, "unhealthy"), nil, 0o600)
		}, asks("0.3.0", "2 tasks run", "WARNING: the health check finds something wrong on this box now, and the new release would most likely fail it too.\nsudo journalctl -u agentbox-health.service says what it is.\n\n"),
			"update: that was not yes, so nothing has changed"},
		{"the unit fails", "yes\n", nil, check, func(dir string) { os.WriteFile(filepath.Join(dir, "code-systemd-run"), []byte("1"), 0o644) },
			asks("0.3.0", "no task runs", "") + step3, "update: it stopped (exit status 1), and agentbox 0.3.0 runs on: sudo journalctl -u update-agentbox.service shows all of it"},
		{"all that can be wrong", "yes\n", nil, "echo 'install.sh: this box lacks git' >&2; exit 1", func(dir string) {
			os.Remove(currentLink)
			os.Symlink("releases/0.5.0", currentLink)
			updateBox.ready = func(string) error { return gens.ErrBusy }
			state(rootd.UpdateState{Busy: "pnd_1 holds the OS lock", Room: "an update takes 2 bytes of /bootpart, which has 1 free"}, nil)("")
			os.Remove(firstbootDone)
			os.WriteFile(updateBox.budgets, []byte("x"), 0o644)
			os.Mkdir(filepath.Dir(updateBox.policy), 0o777)
			os.WriteFile(updateBox.policy, []byte("x"), 0o666)
		}, "", `update: this box can't go to agentbox 0.4.0 now, and nothing has changed:
- this box runs agentbox 0.5.0, which is not older than 0.4.0: an update can't go back
- busy: an os.apply trial is pending
- pnd_1 holds the OS lock
- an update takes 2 bytes of /bootpart, which has 1 free
- the box's first start is not over: sudo journalctl -u agentbox-firstboot.service shows how far it is
- install.sh --check: exit status 1: install.sh: this box lacks git
- the new release can't read DIR/budgets.toml: ...
- the new release can't read DIR/policy/custom.cedar: ...`},
		{"rootd.db can't be read", "yes\n", nil, check, state(rootd.UpdateState{}, errors.New("rootd.db: no such table: os_lock")), "",
			"update: this box can't go to agentbox 0.4.0 now, and nothing has changed:\n- rootd.db: no such table: os_lock"},
		{"another update is under way", "yes\n", nil, check, func(string) {
			systemctl = func(args ...string) ([]byte, error) {
				if s := strings.Join(args, " "); s != "is-active --quiet "+updateUnit {
					t.Errorf("systemctl %s", s)
				}
				return nil, nil
			}
			updateBox.ready = func(string) error { t.Error("asked more"); return nil }
		}, "", "update: this box can't go to agentbox 0.4.0 now, and nothing has changed:\n- another update is under way: sudo journalctl -fu update-agentbox.service shows it"},
		{"another one began at the question", "yes\n", nil, check, func(string) {
			asked := 0
			systemctl = func(...string) ([]byte, error) {
				if asked++; asked == 2 {
					return nil, nil
				}
				return nil, errors.New("exit status 3")
			}
		}, asks("0.3.0", "no task runs", ""), "update: another update is under way: sudo journalctl -fu update-agentbox.service shows it. This one has changed nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, said := newUpdateBox(t)
			at := updateFolder(t, tc.install)
			if tc.set != nil {
				tc.set(dir)
			}
			*said = append(*said, "os: clone gen-1 -> gen-8\nReading package lists...\n", "", "os: arm gen-8\nagentbox: the box restarts\x1b[2J\n")
			in, typed, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			typed.WriteString(tc.types)
			typed.Close()
			defer func(f *os.File) { os.Stdin = f }(os.Stdin)
			os.Stdin = in
			var out []byte
			shown := stderr(t, func() {
				out, err = stdout(t, func() error { return run(append([]string{"update", "apply", at}, tc.args...)) })
			})
			in.Close()
			if want := tc.out; want == "" && string(out) != "Step 2 of 3: checking the box\n" || want != "" && string(out) != want {
				t.Errorf("printed %q, want %q", out, want)
			}
			got := ""
			if err != nil {
				got = strings.ReplaceAll(err.Error(), dir, "DIR")
			}
			for i, l := range strings.Split(tc.err, "\n") { // what the two parsers say is theirs
				if head, ok := strings.CutSuffix(l, "..."); ok {
					if ls := strings.Split(got, "\n"); i < len(ls) && strings.HasPrefix(ls[i], head) && len(ls[i]) > len(head) {
						ls[i] = l
						got = strings.Join(ls, "\n")
					}
				}
			}
			if got != tc.err {
				t.Errorf("said %q, want %q", got, tc.err)
			}
			argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
			if !strings.Contains(tc.out, step3) {
				if argv != nil || shown != "" {
					t.Errorf("ran %q, and showed %q", argv, shown)
				}
			} else {
				exe, _ := os.Executable()
				if want := "--unit=update-agentbox.service --quiet --wait --collect --service-type=exec -p PrivateMounts=yes -p RuntimeMaxSec=2h " + exe + " update apply --unit " + at + "\n"; string(argv) != want {
					t.Errorf("ran systemd-run %q, want %q", argv, want)
				}
				if want := "os: clone gen-1 -> gen-8\nos: arm gen-8\nagentbox: the box restarts\\u001b[2J\n"; shown != want {
					t.Errorf("showed %q, want %q", shown, want)
				}
				if g, err := os.ReadFile(filepath.Join(dir, "group")); err != nil || strings.TrimSpace(string(g)) == fmt.Sprint(syscall.Getpgrp()) {
					t.Errorf("systemd-run is in this program's process group %s (%v): a Ctrl-C would reach it", g, err)
				}
			}
			if at := folders(t); at != nil {
				t.Errorf("left %q", at)
			}
		})
	}
}

// TestUpdateApplyFolder: update apply works in no folder but one that agentbox update makes, as it deletes it at the end.
func TestUpdateApplyFolder(t *testing.T) {
	dir, _ := newUpdateBox(t)
	at := updateFolder(t, "exit 0\n")
	for _, args := range [][]string{{}, {dir}, {updateDirs}, {at + "/bin"}, {at, at}, {dir + "/../" + filepath.Base(at)}, {"--unit"}, {"--unit", dir}} {
		if err := run(append([]string{"update", "apply"}, args...)); err == nil || err.Error() != "update apply: agentbox update FILE runs this, with the folder that it has made" {
			t.Errorf("%q: %v", args, err)
		}
	}
	updateBox.root = func() bool { return false }
	for _, args := range [][]string{{at}, {at, "--unit"}} {
		if err := run(append([]string{"update", "apply"}, args...)); err == nil || err.Error() != "update apply: run agentbox update FILE as root" {
			t.Errorf("%q: %v", args, err)
		}
	}
	if got := folders(t); !slices.Equal(got, []string{at}) {
		t.Errorf("the folders %q", got)
	}
}

// TestUpdateStopped: a Ctrl-C while either program checks something deletes the folder, and one once the unit has it doesn't.
func TestUpdateStopped(t *testing.T) {
	const ctrlC = "#!/bin/sh\nkill -INT $PPID\nexec sleep 10\n"
	if at := os.Getenv("UPDATE_STOPS_AT"); at != "" {
		dir, _ := newUpdateBox(t)
		file, body := filepath.Join(dir, "agentbox-0.4.0.tgz"), "exit 0\n"
		if at == "install.sh" {
			body = ctrlC
		}
		if err := errors.Join(os.WriteFile(file, []byte("x"), 0o600), os.WriteFile(file+".minisig", []byte("x"), 0o600), os.WriteFile(filepath.Join(dir, "bin", at), []byte(ctrlC), 0o755)); err != nil {
			t.Fatal(err)
		}
		args := []string{"update", file}
		if at != "minisign" {
			args = []string{"update", "apply", updateFolder(t, body), "--yes"}
		}
		t.Fatalf("no signal has ended it: %v", run(args))
	}
	for at, stays := range map[string]bool{"minisign": false, "install.sh": false, "systemd-run": true} {
		tmp := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateStopped$")
		cmd.Env = append(os.Environ(), "UPDATE_STOPS_AT="+at, "TMPDIR="+tmp)
		err := cmd.Run()
		got, _ := filepath.Glob(filepath.Join(tmp, "*", "*", "update-*"))
		if code := cmd.ProcessState.ExitCode(); (code == 130) == stays || code == 0 || (len(got) == 1) != stays {
			t.Errorf("a Ctrl-C at %s: %v, and the folder: %q", at, err, got)
		}
	}
}

// TestUpdateUnit: the unit works in its own mount namespace and under gens' lock, which it holds until the box goes down. A
// restart that doesn't come takes the trial back. It never opens rootd.db to write, whatever an alert needs (#1167).
func TestUpdateUnit(t *testing.T) {
	trial := &gens.Pending{Gen: "gen-8"}
	for _, tc := range []struct {
		name string
		set  func(step func(string))
		want string // the steps
		err  string
	}{
		{"a good one", nil, "private, mount, lock, before, net, arm, reboot, unlock", ""},
		{"in the host's namespace", func(func(string)) { applyBox.private = func() error { return gens.ErrHostMounts } }, "", "update apply: this runs only in a private mount namespace"},
		{"no mounts", func(step func(string)) {
			applyBox.mount = func() (string, error) { step("mount"); return "", errors.New("no mount") }
		}, "private, mount", "no mount"},
		{"no lock", func(step func(string)) {
			applyBox.lock = func(bool) (func(), error) { step("lock"); return nil, errors.New("no lock") }
		}, "private, mount, lock", "no lock"},
		{"rootd.db can't be read", func(step func(string)) {
			updateBox.before = func(string) (rootd.UpdateState, error) {
				step("before")
				return rootd.UpdateState{}, errors.New("no db")
			}
		}, "private, mount, lock, before, unlock", "no db"},
		{"busy by now", func(step func(string)) {
			updateBox.before = func(string) (rootd.UpdateState, error) {
				step("before")
				return rootd.UpdateState{Busy: "an import"}, nil
			}
		}, "private, mount, lock, before, unlock", "an import"},
		{"no room for it by now", func(step func(string)) {
			updateBox.before = func(string) (rootd.UpdateState, error) {
				step("before")
				return rootd.UpdateState{Room: "no room"}, nil
			}
		}, "private, mount, lock, before, unlock", "no room"},
		{"the build fails", func(step func(string)) {
			updateBox.arm = func(gens.Update, string) (*gens.Pending, error) { step("arm"); return nil, errors.New("no build") }
		}, "private, mount, lock, before, net, arm, unlock", "no build"},
		{"the arm fails after it may have landed", func(step func(string)) {
			updateBox.arm = func(gens.Update, string) (*gens.Pending, error) { step("arm"); return trial, errors.New("no sync") }
		}, "private, mount, lock, before, net, arm, disarm gen-8 /top, unlock", "no sync"},
		{"no restart is possible", func(step func(string)) {
			systemctl = func(...string) ([]byte, error) {
				step("reboot")
				return []byte("inhibited\n"), errors.New("exit status 1")
			}
		}, "private, mount, lock, before, net, arm, reboot, disarm gen-8 /top, unlock", "the box does not restart: exit status 1: inhibited"},
		{"no restart comes, and the trial can't be taken back", func(step func(string)) {
			systemctl = func(...string) ([]byte, error) { step("reboot"); return nil, nil }
			updateBox.wait = time.Millisecond
			updateBox.disarm = func(string, string, string) error { step("disarm"); return errors.New("gen-8 is not discarded") }
		}, "private, mount, lock, before, net, arm, reboot, disarm, unlock", "the box did not restart within 1ms\ngen-8 is not discarded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := newUpdateBox(t)
			at := updateFolder(t, "")
			var steps []string
			step := func(s string) { steps = append(steps, s) }
			applyBox.private = func() error { step("private"); return nil }
			applyBox.mount = func() (string, error) { step("mount"); return "/top", nil }
			applyBox.lock = func(wait bool) (func(), error) {
				if step("lock"); !wait {
					t.Error("a health run's lock would fail the update")
				}
				return func() { step("unlock") }, nil
			}
			updateBox.before = func(string) (rootd.UpdateState, error) { step("before"); return rootd.UpdateState{LastGen: 7}, nil }
			updateBox.net = func() gens.Net { step("net"); return gens.Net{DNS: true} }
			updateBox.arm = func(u gens.Update, top string) (*gens.Pending, error) {
				step("arm")
				if u.From != "0.3.0" || u.To != "0.4.0" || u.Dir != at || u.LastGen != 7 || *u.Base != (gens.Net{DNS: true}) || top != "/top" {
					t.Errorf("arms %+v with %+v, on %s", u, *u.Base, top)
				}
				updateBox.before = func(string) (rootd.UpdateState, error) {
					return rootd.UpdateState{Busy: "an import", Room: "none"}, nil
				}
				if err := u.Busy(); err == nil || err.Error() != "an import" {
					t.Errorf("right before the arm: %v", err)
				}
				updateBox.before = func(string) (rootd.UpdateState, error) { return rootd.UpdateState{Room: "the new system took it"}, nil }
				if err := u.Busy(); err != nil {
					t.Errorf("the finished system needs no more room, but: %v", err)
				}
				// what gens tells in between: nothing of it may open rootd.db
				gens.Alert("", "title", "the build's alert")
				gens.Record(map[string]any{"type": "ALERT", "reason": "x"})
				if err := gens.AfterDelete([]string{}); err != nil {
					t.Errorf("a quota check that fails stops the update: %v", err)
				}
				return trial, nil
			}
			updateBox.disarm = func(gen, op, top string) error {
				step(strings.Join(strings.Fields("disarm "+gen+" "+op+" "+top), " "))
				return nil
			}
			systemctl = func(args ...string) ([]byte, error) {
				step(strings.Join(args, " "))
				return nil, syscall.Kill(os.Getpid(), syscall.SIGTERM) // the shutdown
			}
			if tc.set != nil {
				tc.set(step)
			}
			var err error
			shown := stderr(t, func() { err = run([]string{"update", "apply", "--unit", at}) })
			if got := strings.Join(steps, ", "); got != tc.want || tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.err)) {
				t.Errorf("steps %q, want %q; %v, want %q", got, tc.want, err, tc.err)
			}
			if strings.Contains(tc.want, "reboot") {
				for want, n := range map[string]int{
					"agentbox: the system of agentbox 0.4.0 is ready, and the box restarts now to try it. Log in again in a few minutes: agentbox status says which release runs\n": 1,
					"not queued: rootd.db is the older release's until the restart":                       3, // the build's, the quota check's, and the one that names the restart
					"the audit log misses the ALERT x: rootd.db is the older release's until the restart": 1,
				} {
					if strings.Count(shown, want) != n {
						t.Errorf("showed %q, want %d of %q in it", shown, n, want)
					}
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "rootd.db")); err == nil {
				t.Error("the new release's program opened rootd.db to write")
			}
			if left := folders(t); left != nil {
				t.Errorf("left %q", left)
			}
		})
	}
}
