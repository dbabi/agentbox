package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"

	"agentbox/internal/ptytest"
	"agentbox/internal/recovery"
)

// typing runs agentbox with args on a terminal and types lines there as soon as the terminal shows nothing typed. It
// returns what went to standard output and what the terminal showed, without line ends: both lines are typed at once, so
// their ends can come before the second prompt.
func typing(t *testing.T, lines []string, args ...string) (out, shown string, err error) {
	t.Helper()
	m, s := ptytest.Open(t, 24, 80)
	defer m.Close()
	defer time.AfterFunc(30*time.Second, func() { m.Close() }).Stop() // a hangup ends a read that waits for more
	mode := func() (unix.Termios, error) {
		n, err := unix.IoctlGetTermios(int(s.Fd()), getTermios)
		if err != nil {
			return unix.Termios{}, err
		}
		return *n, nil
	}
	before, _ := mode()
	go func() {
		for n, err := mode(); err == nil && n.Lflag&unix.ECHO != 0; n, err = mode() {
			time.Sleep(time.Millisecond)
		}
		m.WriteString(strings.Join(lines, "\r") + "\r")
	}()
	screen := make(chan string)
	go func() { b, _ := io.ReadAll(m); screen <- string(b) }() // until the slave closes
	in, errw := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = s, s
	b, err := stdout(t, func() error { return run(args) })
	os.Stdin, os.Stderr = in, errw
	if after, _ := mode(); after != before {
		t.Errorf("%q leaves the terminal in another mode", args)
	}
	s.Close()
	return string(b), strings.ReplaceAll(<-screen, "\r\n", ""), err
}

// TestLaptopSecrets: what an owner types for a new box, the passphrase of recovery.key and the admin password, is asked
// for twice and never shown (#997). Each command that reads the key asks for its passphrase, and so does openssl, which
// on macOS is LibreSSL.
func TestLaptopSecrets(t *testing.T) {
	const pass = "correct horse 48"
	dir := filepath.Join(t.TempDir(), "keys")
	key, bin := filepath.Join(dir, "recovery.key"), filepath.Join(dir, "recovery.bin")
	keygen := []string{"recovery", "keygen", "--out", dir}
	for why, lines := range map[string][]string{"are not the same": {pass, pass + "9"}, "8 characters or more": {"1234567", "1234567"}} {
		if _, _, err := typing(t, lines, keygen...); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q typed: %v, want it refused: %s", lines, err, why)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Fatalf("%q typed: it made %s", lines, dir)
		}
	}
	out, shown, err := typing(t, []string{pass, pass}, keygen...)
	if err != nil || !strings.Contains(out, "keep it offline; with its passphrase") || strings.Contains(out, pass) ||
		shown != "Passphrase for recovery.key, 8 characters or more (not shown): The same again: " {
		t.Fatalf("keygen: %v, printed %q, and the terminal shows %q", err, out, shown)
	}
	pub, _ := os.ReadFile(filepath.Join(dir, "recovery.pub"))
	pk, err := recovery.ParsePublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := recovery.Encrypt(pk, []byte(testLUKSKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(t.TempDir(), "box.export")
	if err := os.WriteFile(export, anExport(t, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	decrypt := []string{"recovery", "decrypt", "--key", key, "--in", bin, "--out", "-"}
	for _, tc := range []struct {
		typed string
		args  []string
		out   string
		err   string
	}{
		{pass, decrypt, testLUKSKey, ""},
		{"correct horse 49", decrypt, "", "wrong passphrase"},
		{pass, []string{"export", "verify", "--key", key, "--in", export}, "", "this key doesn't open the file"},
		{"correct horse 49", []string{"export", "verify", "--key", key, "--in", export}, "", "wrong passphrase"},
		{"correct horse 49", []string{"export", "decrypt", "--key", key, "--in", export}, "", "wrong passphrase"},
	} {
		out, shown, err := typing(t, []string{tc.typed}, tc.args...)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) || out != tc.out {
			t.Errorf("%q with %q typed: %v, printed %q; want %q, %q", tc.args, tc.typed, err, out, tc.err, tc.out)
		}
		if shown != "Passphrase for "+key+" (not shown): " {
			t.Errorf("%q: the terminal shows %q", tc.args, shown)
		}
	}
	priv, _ := os.ReadFile(key)
	plain, err := recovery.Unlock(priv, func() (string, error) { return pass, nil })
	if err != nil {
		t.Fatal(err)
	}
	want, _ := pem.Decode(plain)
	tried := 0
	for _, openssl := range []string{"openssl", "/usr/bin/openssl"} {
		if _, err := exec.LookPath(openssl); err != nil {
			continue
		}
		tried++
		b, err := exec.Command(openssl, "pkcs8", "-in", key, "-passin", "pass:"+pass).Output()
		if got, _ := pem.Decode(b); err != nil || got == nil || got.Type != "PRIVATE KEY" || !bytes.Equal(got.Bytes, want.Bytes) {
			t.Errorf("%s doesn't open recovery.key: %v", openssl, err)
		}
	}
	if tried == 0 {
		t.Error("no openssl to open recovery.key with")
	}

	out, shown, err = typing(t, []string{"päss word", "päss word"}, "password-hash")
	if err != nil || !strings.HasPrefix(out, "$2b$12$") || bcrypt.CompareHashAndPassword([]byte(strings.TrimSuffix(out, "\n")), []byte("päss word")) != nil ||
		shown != "Password for the box's admin user (not shown): The same again: " {
		t.Errorf("password-hash: %v, printed %q, and the terminal shows %q", err, out, shown)
	}
	if out, _, err := typing(t, []string{"a password", "another one"}, "password-hash"); err == nil || out != "" {
		t.Errorf("password-hash of two that differ: %v, printed %q", err, out)
	}
}

// TestSecretsPiped: with no terminal the secret is one line of standard input, and nothing is asked. An empty one, as an
// agent's shell gives it, makes nothing.
func TestSecretsPiped(t *testing.T) {
	piped := func(in string, args ...string) (string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "in")
		if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		old := os.Stdin
		defer func() { os.Stdin = old }()
		os.Stdin = f
		out, err := stdout(t, func() error { return run(args) })
		return string(out), err
	}
	dir := filepath.Join(t.TempDir(), "keys")
	for _, args := range [][]string{{"recovery", "keygen", "--out", dir}, {"password-hash"}} {
		if out, err := piped("", args...); err == nil || !strings.Contains(err.Error(), "your own terminal") || out != "" {
			t.Errorf("%q with nothing on standard input: %v, printed %q", args, err, out)
		}
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("recovery keygen made a key without a passphrase")
	}
	for _, args := range [][]string{{"recovery", "keygen", "--out", dir}, {"recovery", "keygen", "--out", dir + "2", "--no-passphrase"}} {
		if _, err := piped("correct horse 48\r\n", args...); err != nil {
			t.Fatal(err)
		}
	}
	for d, typ := range map[string]string{dir: "ENCRYPTED PRIVATE KEY", dir + "2": "PRIVATE KEY"} {
		b, _ := os.ReadFile(filepath.Join(d, "recovery.key"))
		if p, _ := pem.Decode(b); p == nil || p.Type != typ {
			t.Errorf("%s: %+.40v, want a %s", d, p, typ)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "recovery.key"))
	if _, err := recovery.Unlock(b, func() (string, error) { return "correct horse 48", nil }); err != nil {
		t.Errorf("the line's end is part of the passphrase: %v", err)
	}
	out, err := piped("x\n", "password-hash")
	if err != nil || bcrypt.CompareHashAndPassword([]byte(strings.TrimSuffix(out, "\n")), []byte("x")) != nil {
		t.Errorf("password-hash: %v, printed %q", err, out)
	}
	if out, err := piped(strings.Repeat("x", 73), "password-hash"); err == nil || out != "" {
		t.Errorf("password-hash of 73 bytes, of which bcrypt takes 72: %v, printed %q", err, out)
	}
}

// TestLaptopPlaybook runs the ./agentbox commands of setup/PLAYBOOK.md as they stand there, one after the other: an owner and
// a coding agent that follow the page meet no flag or path that doesn't fit, and each line that the page says to compare is in
// the output (#997). Only the image, a download of 3 GB, is left out.
func TestLaptopPlaybook(t *testing.T) {
	page, err := os.ReadFile("../../setup/PLAYBOOK.md")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	keys, pub := filepath.Join(home, "agentbox-keys"), filepath.Join(home, "id.pub")
	hash := filepath.Join(keys, "admin.hash")
	err = os.WriteFile(pub, []byte(edLine(t)+"\n"), 0o600)
	if err := errors.Join(err, os.Mkdir(keys, 0o700)); err != nil {
		t.Fatal(err)
	}
	script := "agentbox() { printf '%s\\n' \"$@\" '' >&3; }\n" // what a shell makes of each command: an argument a line, then an empty one
	for _, b := range regexp.MustCompile("(?s)\n```sh\n(.*?)\n```").FindAllStringSubmatch(string(page), -1) {
		if !strings.Contains(b[1], "./agentbox") {
			continue
		}
		if regexp.MustCompile(`\b(sudo|dd|rm)\b`).MatchString(b[1]) { // this shell is real
			t.Fatalf("this test won't run a block that writes to a disk or deletes:\n%s", b[1])
		}
		script += b[1] + "\n"
	}
	script = strings.NewReplacer("./agentbox", "agentbox", "KEY.pub", pub, "FOLDER", ".").Replace(script)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	sh := exec.Command("sh", "-c", script)
	sh.ExtraFiles = []*os.File{w}
	said, err := sh.CombinedOutput()
	w.Close()
	b, _ := io.ReadAll(r)
	if _, statErr := os.Stat(hash); err != nil || statErr != nil {
		t.Fatalf("the page's commands: %v, %v\n%s", err, statErr, said)
	}
	if err := errors.Join(os.Remove(hash), os.Remove(keys)); err != nil { // keygen makes the directory itself
		t.Fatal(err)
	}
	t.Cleanup(func() { releaseURL, releaseSHA256, releaseKey = "", "", "" })
	releaseURL, releaseSHA256, releaseKey = "https://github.com/acme/box/releases/download/v1/agentbox-1.tgz", strings.Repeat("ab", 32), "RWQ"+strings.Repeat("B", 53)
	const pass = "correct horse 48"
	var ran []string
	for _, c := range strings.Split(strings.TrimSuffix(string(b), "\n\n"), "\n\n") {
		args := strings.Split(c, "\n")
		out, want := "", []string{""}
		switch args[0] {
		case "version":
			err = run(args)
		case "password-hash":
			if out, _, err = typing(t, []string{pass, pass}, args...); err == nil {
				err = os.WriteFile(hash, []byte(out), 0o600)
			}
			if len(out) != 61 || !strings.Contains(string(page), "`admin.hash` with 61 bytes") {
				t.Errorf("admin.hash has %d bytes, which is not what the page says", len(out))
			}
		case "seed":
			i := slices.Index(args, "--usb")
			if i < 0 || i+2 > len(args) {
				t.Fatalf("the page's seed command makes no image: %q", args)
			}
			var o []byte
			o, err = stdout(t, func() error { return run(slices.Delete(args, i, i+2)) })
			out, want = string(o), []string{"release: agentbox ", "approver #1: ", "SHA256:", "recovery.pub SHA-256: "}
		default: // recovery keygen, recovery decrypt
			out, _, err = typing(t, []string{pass, pass}, args...)
			if args[1] == "keygen" && err == nil {
				want = []string{"recovery.pub SHA-256: "}
				if k, _ := os.ReadFile(filepath.Join(keys, "recovery.key")); !bytes.Contains(k, []byte("BEGIN ENCRYPTED PRIVATE KEY")) {
					t.Error("the page makes a recovery.key with no passphrase")
				}
				p, _ := os.ReadFile(filepath.Join(keys, "recovery.pub"))
				pk, _ := recovery.ParsePublic(p)
				ct, _ := recovery.Encrypt(pk, []byte(testLUKSKey))
				err = os.WriteFile(filepath.Join(keys, "recovery.bin"), ct, 0o600) // the scp of step 9
			} else if args[1] == "decrypt" {
				want = []string{testLUKSKey}
			}
		}
		if err != nil {
			t.Fatalf("agentbox %q: %v", args, err)
		}
		for _, l := range want {
			if !strings.Contains(out, l) || l != testLUKSKey && !strings.Contains(string(page), l) {
				t.Errorf("agentbox %q printed %q; it and the page must have %q", args, out, l)
			}
		}
		ran = append(ran, args[0])
	}
	if got := strings.Join(ran, " "); got != "version recovery password-hash seed recovery" {
		t.Errorf("the page runs %q", got)
	}
}
