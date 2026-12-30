package seed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

// FuzzValidate is the trust boundary of `agentbox seed` (issue #10): every operator value lands in YAML and in a root
// shell script, so whatever Validate accepts must render. key holds one --ssh-key per line. The approver invariant:
// the rendered seed writes ApproverPath with the first ssh-ed25519 or sk-ssh-ed25519@openssh.com key, its wire form
// at most MaxApproverKey bytes, and the admin as its comment.
func FuzzValidate(f *testing.F) {
	pub, err := testPub()
	if err != nil {
		f.Fatal(err)
	}
	c := validConfig(f, EncTPM2Tang, "uefi")
	f.Add(c.Hostname, c.AdminUser, c.AdminPasswordHash, c.SSHKeys[0], c.DiskSerial, c.Boot, c.Encryption, c.TangURL, c.TangThp,
		c.MinisignPubKey, c.ReleaseURL, c.ReleaseSHA256, false, pub)
	for _, enc := range []string{EncAuto, EncNone} { // no serial: the installer asks
		key := pub
		if enc == EncNone {
			key = nil
		}
		f.Add(c.Hostname, c.AdminUser, c.AdminPasswordHash, c.SSHKeys[0], "", "", enc, "", "", c.MinisignPubKey, c.ReleaseURL, c.ReleaseSHA256, false, key)
	}
	f.Add("agentbox", "root", "$6$rounds=100000$salt$"+string(bytes.Repeat([]byte("a"), 86)), "ssh-rsa AAAAB3NzaC1yc2E=", "x'y", "bios", EncNone, "", "",
		"RW", "http://10.0.2.2:8080/a.tgz", "", true, []byte{})
	f.Add("box", "boxadmin", c.AdminPasswordHash, c.SSHKeys[0], "s", "uefi", EncTPM2Tang, "http://10.0.0.1:0/x", "t", c.MinisignPubKey,
		"https://h:99999/x", c.ReleaseSHA256, false, []byte("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n"))
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	ed := strings.Fields(c.SSHKeys[0])
	edKey, _ := base64.StdEncoding.DecodeString(ed[1])
	ecLine := keyLine(sshWire([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), ec.PublicKey().Bytes()), "you@laptop")
	sk := func(n int) string { // an sk key of n bytes on the wire: type 4+26, key 4+32, then the application string's
		return keyLine(sshWire([]byte("sk-ssh-ed25519@openssh.com"), edKey[19:], []byte("ssh:"+strings.Repeat("a", n-74))), "fido")
	}
	for _, keys := range []string{ecLine + "\n" + c.SSHKeys[0], ecLine + "\n" + sk(512) + "\n" + c.SSHKeys[0], ecLine, sk(513)} {
		f.Add(c.Hostname, "box-admin", c.AdminPasswordHash, keys, c.DiskSerial, "uefi", EncNone, "", "", c.MinisignPubKey,
			c.ReleaseURL, c.ReleaseSHA256, false, []byte{})
	}
	f.Fuzz(func(t *testing.T, host, user, hash, key, serial, boot, enc, tang, thp, mini, rel, sum string, dev bool, pub []byte) {
		c := &Config{Hostname: host, AdminUser: user, AdminPasswordHash: hash, SSHKeys: strings.Split(key, "\n"), DiskSerial: serial, Boot: boot,
			Encryption: enc, TangURL: tang, TangThp: thp, RecoveryPubPEM: pub, MinisignPubKey: mini, ReleaseURL: rel, ReleaseSHA256: sum, Dev: dev}
		if c.Validate() != nil {
			return
		}
		ud, err := Render(c)
		if err != nil {
			t.Fatalf("Validate passed, Render failed: %v", err)
		}
		var first []string
		for _, k := range c.SSHKeys {
			if first = strings.Fields(k); first[0] == "ssh-ed25519" || first[0] == "sk-ssh-ed25519@openssh.com" {
				break
			}
			first = nil
		}
		if first == nil {
			t.Fatalf("Validate passed a seed with no ed25519-family key: %q", c.SSHKeys)
		}
		blob, err := base64.StdEncoding.DecodeString(first[1])
		if err != nil || len(blob) > MaxApproverKey {
			t.Fatalf("approver key of %d bytes passed (%v)", len(blob), err)
		}
		want := "printf '%s\\n' '" + first[0] + " " + base64.StdEncoding.EncodeToString(blob) + " " + c.AdminUser + "' > /mnt/new" + ApproverPath + ";"
		installs := []string{string(ud)}
		if c.DiskSerial == "" {
			installs = nil
			for name, s := range seedFiles(t, ud) {
				if strings.HasSuffix(name, ".yaml") {
					installs = append(installs, s)
				}
			}
			if n := map[string]int{EncAuto: 4}[c.Encryption]; len(installs) != max(n, 2) {
				t.Fatalf("a seed without a serial holds %d installs", len(installs))
			}
		}
		line, _ := c.Approver()
		for _, s := range installs {
			if !reUser.MatchString(c.AdminUser) || strings.Count(s, want) != 1 || !strings.Contains(want, "'"+line+"'") {
				t.Fatalf("the seed does not write approver #1 %q once as %q", first, want)
			}
		}
	})
}
