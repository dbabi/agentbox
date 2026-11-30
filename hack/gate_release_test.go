package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"agentbox/internal/seed"
)

// TestGateReleaseEnv: the firstboot env that gate.sh's RELEASE_TAG mode writes on the box (#99) is byte for byte the
// one a seed with the same release values writes, so the install it checks is the one a real seed gets.
func TestGateReleaseEnv(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	fb := regexp.MustCompile(`(?m)^fbenv\(\) .*$`).Find(src)
	if fb == nil {
		t.Fatal("fbenv not found in gate.sh")
	}
	key, err := os.ReadFile("../keys/release-minisign.pub")
	if err != nil {
		t.Fatal(err)
	}
	url := "https://github.com/dbabi/agentbox/releases/download/v0.1.0/agentbox-0.1.0.tgz"
	sha := "a55bd540c84d73e9a7f6e4b557189f5599d9a749eb874ceb19d3b2da6252385e"
	k := strings.Split(string(key), "\n")[1]
	dir := t.TempDir()
	run := func(script, out string) []byte {
		t.Helper()
		if b, err := exec.Command(dash, "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a := filepath.Join(dir, "gate.env")
	gate := run(string(fb)+"\nURL='"+url+"'; fbenv "+sha+" "+k+" | sed 's|/etc/agentbox-firstboot.env|"+a+"|' | "+dash, a)

	c := &seed.Config{Hostname: "agentbox", AdminUser: "boxadmin", DiskSerial: "QM00001", Boot: "bios", Encryption: seed.EncNone,
		AdminPasswordHash: "$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23",
		SSHKeys:           []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBhs1Kb0VuOaEaDdUN1iXvE6yfOQVvfnVYXnUTYfP4GS x"},
		MinisignPubKey:    k, ReleaseURL: url, ReleaseSHA256: sha}
	ud, err := seed.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ *(printf '%s\\n' 'AGENTBOX_RELEASE_URL=.*\\)\n *> /mnt/new/etc/agentbox-firstboot.env$`).FindSubmatch(ud)
	if m == nil {
		t.Fatal("the seed's firstboot env line not found")
	}
	b := filepath.Join(dir, "seed.env")
	if s := run(string(m[1][:len(m[1])-1])+" > "+b, b); string(s) != string(gate) {
		t.Errorf("gate.sh writes\n%s\nthe seed writes\n%s", gate, s)
	}
}

// TestGateReleaseGuard runs gate.sh's commit guard under dash in a scratch repo (#99). A RELEASE_TAG gate may install
// the release only from a checkout of the tag's commit with nothing changed outside hack/. An untracked file counts,
// even where git config hides those: go build compiles it into the agentbox that rendered the seed. Before it stops
// the gate, the guard powers the VM off and fails on any failed check so far.
func TestGateReleaseGuard(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	guard := regexp.MustCompile(`(?s)\n *if \[ "\$\(git rev-parse HEAD\)" != "\$RC" \].*?\n *fi\n`).Find(src)
	if guard == nil {
		t.Fatal("the RELEASE_TAG commit guard not found in gate.sh")
	}
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	sh := func(dir, script string) (string, error) {
		c := exec.Command(dash, "-euc", script)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	for _, c := range []struct {
		name, change string // change: run in the checkout of the tag's commit
		install      bool
	}{
		{"the tag's commit, clean", "", true},
		{"a change in hack/", "echo '# fixed' >> hack/gate.sh", true},
		{"a new file in hack/", "echo x > hack/new.sh", true},
		{"an ignored file", "mkdir .vm && echo x > .vm/gate-none.txt", true},
		{"a change outside hack/", "echo '// changed' >> cmd/main.go", false},
		{"a staged change outside hack/", "echo '// staged' >> cmd/main.go && git add cmd/main.go", false},
		{"an untracked file outside hack/", "echo 'package main' > cmd/extra.go", false},
		{"an untracked file, with git config hiding them", "git config status.showUntrackedFiles no && echo 'package main' > cmd/extra.go", false},
		{"another commit", "echo '# later' >> hack/gate.sh && git commit -qam later", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if out, err := sh(dir, "git init -q && mkdir hack cmd && echo /.vm/ > .gitignore && echo '#!/bin/sh' > hack/gate.sh && "+
				"echo 'package main' > cmd/main.go && git add . && git commit -qm v9.9.9"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			rc, err := sh(dir, "git rev-parse HEAD")
			if err != nil {
				t.Fatalf("%v\n%s", err, rc)
			}
			rc = strings.TrimSpace(rc)
			if out, err := sh(dir, c.change); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			out, err := sh(dir, "RC="+rc+" RTAG=v9.9.9\n"+
				`vm_off() { echo vm_off; }; verdict() { echo "verdict $1" >&2; }; die() { echo "die: $*"; exit 1; }`+string(guard)+"echo install\n")
			if c.install {
				if err != nil || out != "install\n" {
					t.Errorf("the guard stopped the install: %v\n%s", err, out)
				}
				return
			}
			if err == nil || !regexp.MustCompile(`^vm_off\nverdict 1\ndie: .*`+rc+`.*\n$`).MatchString(out) {
				t.Errorf("want vm_off, the verdict on the checks so far, then a die naming %s; got %v\n%s", rc, err, out)
			}
		})
	}
}
