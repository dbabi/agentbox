// Package seed renders the NoCloud autoinstall seed for a stock Ubuntu Server
// 26.04 ISO (ARCHITECTURE.md §3.1, Appendix A).
//
// Every operator-supplied value crosses a trust boundary into YAML and into a
// root shell script that runs in the installer, so each one is validated
// against a strict pattern before rendering. YAML scalars are emitted as JSON
// strings (valid YAML). Shell-embedded values use charsets that cannot contain
// a single quote.
package seed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/recovery"
)

//go:embed user-data.tmpl
var userDataTmpl string

//go:embed install-error.sh
var installError string

//go:embed ask.sh
var askDisk string

// diskMark stands for the disk's ID_SERIAL in a seed without a DiskSerial, until ask.sh knows it.
const diskMark = "@AGENTBOX_DISK@"

// Encryption modes (ARCHITECTURE.md §3.1).
const (
	EncTPM2Tang = "tpm2+tang"
	EncTPM2     = "tpm2"
	EncNone     = "none"
	EncAuto     = "auto" // only without a DiskSerial: EncTPM2 if the PC has a TPM 2.0, else EncNone, as its screen says
)

// Config is everything `agentbox seed` needs: public keys plus the admin password hash (keep the seed private).
type Config struct {
	Hostname          string
	AdminUser         string
	AdminPasswordHash string   // yescrypt ($y$...) or sha512-crypt with rounds >= 100000, e.g. from `mkpasswd -m yescrypt`
	SSHKeys           []string // OpenSSH public keys
	SSHFrom           []string // prefixes the firewall takes SSH from; none means fw.DefaultSSHFrom
	DiskSerial        string   // udev ID_SERIAL: `udevadm info --query=property --property=ID_SERIAL --value /dev/DISK`; empty: ask.sh asks on the PC's screen
	Boot              string   // "uefi" | "bios"; empty without a DiskSerial: ask.sh finds it
	Encryption        string   // EncTPM2Tang | EncTPM2 | EncNone | EncAuto
	TangURL           string   // required for tpm2+tang
	TangThp           string   // Tang signing-key thumbprint (`tang-show-keys`), required for tpm2+tang
	RecoveryPubPEM    []byte   // RSA-4096 PKIX PEM; required unless Encryption is EncNone
	MinisignPubKey    string   // release verification key
	ReleaseURL        string   // https URL of the agentbox release tarball
	ReleaseSHA256     string   // that tarball's SHA-256: minisign alone accepts any older signed release
	Dev               bool     // QEMU VM only: also accept http://10.0.2.2:PORT release URLs
}

// ApproverPath holds approver #1's key line (ARCHITECTURE.md §5.4), which rootd imports into its approvers table.
const ApproverPath = "/etc/agentbox/approver-1.pub"

// MaxApproverKey caps an ssh-ed25519 or sk-ssh-ed25519@openssh.com key's wire form, so an SSHSIG over it stays under
// auditd's 1 KiB record string: x/crypto takes an sk key's application string of any length.
const MaxApproverKey = 512

var (
	reHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reUser     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`) // the approver name grammar: the admin is approver #1
	// The seed holds the hash, so it must survive an offline guessing attack: sha512-crypt's default 5000 rounds don't.
	reSHA512   = regexp.MustCompile(`^\$6\$rounds=[1-9][0-9]{5,8}\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{85}[./01]$`) // 100000+ rounds
	reYescrypt = regexp.MustCompile(`^\$y\$[./A-Za-z0-9]{3,}\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}$`)
	reSSHKey   = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,3}( [A-Za-z0-9@._+-]{1,128})?$`)
	reSerial   = regexp.MustCompile(`^[A-Za-z0-9._:#+=@-]{1,128}$`) // udev ID_SERIAL charset minus nothing a shell or YAML cares about
	reMinisign = regexp.MustCompile(`^RW[A-Za-z0-9+/]{54}$`)
	reHTTPS    = regexp.MustCompile(`^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	reDevURL   = regexp.MustCompile(`^http://10\.0\.2\.2:[0-9]{1,5}(/[A-Za-z0-9._~/-]*)?$`) // the QEMU user-network host (hack/release-serve)
	reSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reTangURL  = regexp.MustCompile(`^http://([0-9]{1,3}(\.[0-9]{1,3}){3})(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	reThp      = regexp.MustCompile(`^[A-Za-z0-9_-]{20,128}$`)
)

// Validate reports every problem at once, so the operator can fix them in one pass.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !reHostname.MatchString(c.Hostname) {
		bad("hostname %q: lowercase RFC 1123 label required", c.Hostname)
	}
	if !reUser.MatchString(c.AdminUser) {
		bad("admin user %q: need a lowercase letter, then up to 31 lowercase letters, digits or dashes (the admin is approver #1, and approver names have that form)", c.AdminUser)
	} else if reservedUser(c.AdminUser) {
		bad("admin user %q: reserved by the Ubuntu 26.04 installer or by agentbox accounts; use e.g. boxadmin", c.AdminUser)
	}
	if !reYescrypt.MatchString(c.AdminPasswordHash) && !reSHA512.MatchString(c.AdminPasswordHash) {
		bad("admin password hash: need yescrypt ($y$...) or sha512-crypt with rounds=100000 or more; create one with " +
			"`mkpasswd -m yescrypt` (Debian/Ubuntu package whois). `openssl passwd -6` uses 5000 rounds and is refused")
	}
	if len(c.SSHKeys) == 0 {
		bad("at least one --ssh-key is required (SSH password login is disabled)")
	} else if !slices.ContainsFunc(c.SSHKeys, approverKey) {
		bad("--ssh-key: no ssh-ed25519 or sk-ssh-ed25519@openssh.com key; the first one becomes approver #1, who signs " +
			"approvals, and ECDSA and RSA keys can't. Make one with `ssh-keygen -t ed25519`")
	}
	for _, k := range c.SSHKeys {
		if !reSSHKey.MatchString(k) || !sshKeyOK(k) {
			bad("ssh key %.40q…: not a valid OpenSSH public key line (or the comment has unsupported characters)", k)
		} else if b, _ := base64.StdEncoding.DecodeString(strings.Fields(k)[1]); approverKey(k) && len(b) > MaxApproverKey {
			bad("ssh key %.40q…: %d bytes; an ssh-ed25519 or sk-ssh-ed25519@openssh.com key may have at most %d, so an "+
				"approval signature over it stays under 1 KiB", k, len(b), MaxApproverKey)
		}
	}
	if len(c.SSHFrom) > 0 {
		if _, err := fw.ParseSSHFrom([]byte(strings.Join(c.SSHFrom, "\n"))); err != nil {
			bad("--ssh-from: %v", err)
		}
	}
	ask := c.DiskSerial == ""
	if !ask && !reSerial.MatchString(c.DiskSerial) {
		bad("disk serial %q: need the disk's udev ID_SERIAL ([A-Za-z0-9._:#+=@-]); on the target run "+
			"`udevadm info --query=property --property=ID_SERIAL --value /dev/DISK` (lsblk SERIAL is the short form and never matches), "+
			"or leave --disk-serial out: the installer then asks on the PC's screen", c.DiskSerial)
	}
	switch {
	case ask && c.Boot != "":
		bad("boot %q: --boot only applies with --disk-serial; without it the installer finds the PC's boot mode itself", c.Boot)
	case !ask && c.Boot != "uefi" && c.Boot != "bios":
		bad("boot %q: must be uefi or bios", c.Boot)
	}
	switch c.Encryption {
	case EncTPM2Tang:
		if m := reTangURL.FindStringSubmatch(c.TangURL); m == nil || !portOK(c.TangURL) {
			bad("tang url %q: http://<LAN IPv4>[:port][/path] required, port 1-65535 (the 26.04 dracut initramfs has no DNS resolver or CA bundle)", c.TangURL)
		} else if ip, err := netip.ParseAddr(m[1]); err != nil || !ip.IsPrivate() {
			bad("tang url %q: %s is not a private LAN address; tpm2+tang protects away from home only if Tang is unreachable from outside", c.TangURL, m[1])
		}
		if !reThp.MatchString(c.TangThp) {
			bad("tang thp %q: base64url thumbprint required for tpm2+tang (run `tang-show-keys` on the Tang host)", c.TangThp)
		}
	case EncTPM2, EncNone, EncAuto:
		if c.TangURL != "" || c.TangThp != "" {
			bad("tang url/thp only apply to --encryption=tpm2+tang")
		}
		if c.Encryption == EncAuto && !ask {
			bad("encryption auto: only without --disk-serial, because the PC's screen says there whether the disk gets encrypted")
		}
	default:
		bad("encryption %q: must be tpm2+tang, tpm2, none or, without --disk-serial, auto", c.Encryption)
	}
	encrypted := c.Encryption == EncTPM2Tang || c.Encryption == EncTPM2 || c.Encryption == EncAuto
	switch {
	case c.Encryption == EncNone && len(c.RecoveryPubPEM) > 0:
		bad("--recovery-pub only applies to encrypted modes")
	case encrypted && len(c.RecoveryPubPEM) == 0:
		bad("--recovery-pub is required for --encryption=%s (create one with `agentbox recovery keygen`)", c.Encryption)
	case encrypted:
		if _, err := recovery.ParsePublic(c.RecoveryPubPEM); err != nil {
			bad("%v (create one with `agentbox recovery keygen`)", err)
		}
	}
	if mk, err := base64.StdEncoding.DecodeString(c.MinisignPubKey); !reMinisign.MatchString(c.MinisignPubKey) || err != nil || len(mk) != 42 || string(mk[:2]) != "Ed" {
		bad("minisign public key: expected the 56-char Ed25519 minisign key starting with RW")
	}
	if !(reHTTPS.MatchString(c.ReleaseURL) || c.Dev && reDevURL.MatchString(c.ReleaseURL)) || !portOK(c.ReleaseURL) {
		bad("release url %q: https://host[:port]/path without query string required, port 1-65535 (with --dev, also http://10.0.2.2:PORT/path)", c.ReleaseURL)
	}
	if !reSHA256.MatchString(c.ReleaseSHA256) {
		bad("release sha256 %q: the tarball's SHA-256 is required, 64 lowercase hex digits (make release prints it); minisign alone would accept any older signed release", c.ReleaseSHA256)
	}
	return errors.Join(errs...)
}

// portOK reports whether URL u, already matched by one of the URL patterns above, has no port or one in 1-65535.
func portOK(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	n, err := strconv.ParseUint(p.Port(), 10, 16)
	return p.Port() == "" || err == nil && n > 0
}

// sshKeyOK checks the key blob as sshd reads an authorized key (OpenSSH sshkey_from_blob), so a seed never installs a
// box whose only keys sshd ignores (allow-pw is false): every field fits its declared length, no byte is left over,
// the type string equals the line's key type, and the key fields are valid for that type.
func sshKeyOK(line string) bool {
	f := strings.Fields(line)
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return false
	}
	var w [][]byte // every field of these types is a string or an mpint: a uint32 length, then the bytes (RFC 4251 §5)
	for len(b) > 0 {
		if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
			return false
		}
		n := 4 + int(binary.BigEndian.Uint32(b))
		w, b = append(w, b[4:n]), b[n:]
	}
	if len(w) == 0 || string(w[0]) != f[0] {
		return false
	}
	switch k := w[1:]; f[0] {
	case "ssh-ed25519": // string key
		return len(k) == 1 && len(k[0]) == ed25519.PublicKeySize
	case "sk-ssh-ed25519@openssh.com": // string key, string application: a C string, with a NUL only at its end
		return len(k) == 2 && len(k[0]) == ed25519.PublicKeySize && !bytes.Contains(bytes.TrimSuffix(k[1], []byte{0}), []byte{0})
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": // string curve, string point
		if len(k) != 2 || "ecdsa-sha2-"+string(k[0]) != f[0] {
			return false
		}
		// shortcut: sshd also refuses a point with a coordinate of at most half the order's bits, or of order-1 or more;
		// no generated key has one (odds below 2^-120), so add those checks only if one ever shows up
		curve := map[string]ecdh.Curve{"nistp256": ecdh.P256(), "nistp384": ecdh.P384(), "nistp521": ecdh.P521()}[string(k[0])]
		_, err := curve.NewPublicKey(k[1]) // uncompressed, on the curve, not the identity
		return err == nil
	case "ssh-rsa": // mpint e, mpint n; refuse moduli under 3072 bits
		return len(k) == 2 && mpintBits(k[0]) >= 0 && mpintBits(k[1]) >= 3072
	}
	return false
}

// approverKey reports whether key line k has a type an approver may hold (ARCHITECTURE.md Appendix E: approvers.ssh_pub).
func approverKey(k string) bool {
	t, _, _ := strings.Cut(k, " ")
	return t == "ssh-ed25519" || t == "sk-ssh-ed25519@openssh.com"
}

// Approver is approver #1 (ARCHITECTURE.md §5.4) of a validated Config: the first ssh-ed25519 or
// sk-ssh-ed25519@openssh.com key in --ssh-key order, as ApproverPath holds it, with the admin as its comment, and its
// fingerprint as `ssh-keygen -l` prints it. The line holds the validated key bytes, never the operator's text.
func (c *Config) Approver() (line, fingerprint string) {
	for _, k := range c.SSHKeys {
		if f := strings.Fields(k); approverKey(k) && len(f) > 1 {
			b, err := base64.StdEncoding.DecodeString(f[1])
			if err != nil {
				return "", ""
			}
			sum := sha256.Sum256(b)
			return f[0] + " " + base64.StdEncoding.EncodeToString(b) + " " + c.AdminUser, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}
	}
	return "", ""
}

// mpintBits returns the bit length of the mpint m, or -1 where sshd refuses it (sshbuf_get_bignum2_bytes_direct):
// negative, longer than 2049 bytes, or over 16384 bits.
func mpintBits(m []byte) int {
	n := new(big.Int).SetBytes(m).BitLen()
	if len(m) > 2049 || len(m) > 0 && m[0] >= 0x80 || n > 16384 {
		return -1
	}
	return n
}

type view struct {
	Config
	Encrypted     bool
	BIOS          bool
	Packages      string
	KernelArgs    string
	ClevisPin     string
	ClevisConfig  string
	Early         []string // early-commands, in order
	InstallError  string   // install-error.sh, which error-commands runs
	SSHFromCmd    string   // writes fw.SSHFromPath on the target when --ssh-from is given
	ApproverCmd   string   // writes ApproverPath on the target, root:root 0644
	DracutModules string   // forced into every initrd, so a rebuild that sees no disks still unlocks and mounts root
	InitrdFiles   string   // checked in every kernel's initrd at install
}

func (c *Config) view() (view, error) {
	v := view{Config: *c, Encrypted: c.Encryption != EncNone, BIOS: c.Boot == "bios", InstallError: installError}
	pkgs := []string{"btrfs-progs", "minisign", "nftables", "podman", "crun", "systemd-container",
		"systemd-zram-generator", "curl", "openssl"}
	// rd.timeout: an initrd that can't find root (one built without btrfs.ko) gives up and reboots instead of waiting
	// forever; 600 s outlasts crypttab's 300 s prompt, so a recovery key can still be typed
	v.KernelArgs = "panic=10 rd.emergency=reboot rd.shell=0 rd.timeout=600"
	v.DracutModules, v.InitrdFiles = "btrfs", "btrfs.ko"
	// subiquity binds `serial:` to the first probed disk with an equal udev ID_SERIAL and never reports duplicates;
	// curtin's storage v1 then re-resolves the serial by /dev/disk/by-id substring. Stop before storage runs unless
	// exactly one disk has this ID_SERIAL and no other device's by-id name contains it. Prints every disk's ID_SERIAL.
	v.Early = []string{`udevadm settle; S='` + c.DiskSerial + `'; n=0; D=; for b in /sys/block/*; do ` +
		`s=$(udevadm info --query=property --property=ID_SERIAL --value "$b" 2>/dev/null); ` +
		`echo "agentbox: disk ${b##*/} ID_SERIAL=$s" >&2; [ "$s" = "$S" ] && { n=$((n+1)); D=${b##*/}; }; done; ` +
		`[ "$n" -eq 1 ] || { echo "agentbox: --disk-serial $S matched $n disks, need exactly 1" >&2; exit 1; }; ` +
		`for l in /dev/disk/by-id/*"$S"*; do [ -e "$l" ] || continue; r=$(readlink -f "$l"); r=${r##*/}; ` +
		`[ -e "/sys/class/block/$r/partition" ] && r=$(basename "$(dirname "$(readlink -f "/sys/class/block/$r")")"); ` +
		`[ "$r" = "$D" ] || { echo "agentbox: $l also contains $S (curtin matches by-id substrings)" >&2; exit 1; }; done`,
		`M=http://archive.ubuntu.com/ubuntu; [ "$(dpkg --print-architecture)" = amd64 ] || M=http://ports.ubuntu.com/ubuntu-ports; ` +
			`curl -fsS --connect-timeout 10 --retry 10 --retry-delay 3 --retry-all-errors -o /dev/null "$M/dists/resolute/InRelease"`}
	if len(c.SSHFrom) > 0 {
		ps, err := fw.ParseSSHFrom([]byte(strings.Join(c.SSHFrom, "\n")))
		if err != nil {
			return v, err
		}
		q := make([]string, len(ps)) // the parsed prefixes, never the operator's bytes
		for i, p := range ps {
			q[i] = "'" + p.String() + "'"
		}
		v.SSHFromCmd = "mkdir -p /mnt/new" + filepath.Dir(fw.SSHFromPath) + " && printf '%s\\n' " + strings.Join(q, " ") + " > /mnt/new" + fw.SSHFromPath
	}
	line, _ := c.Approver()
	if line == "" {
		return v, errors.New("no approver key") // Validate refuses this seed
	}
	// three commands, not an && list: set -e ignores a failure anywhere in one but its last command
	v.ApproverCmd = "mkdir -p /mnt/new" + filepath.Dir(ApproverPath) + "; printf '%s\\n' '" + line + "' > /mnt/new" + ApproverPath +
		"; chmod 0644 /mnt/new" + ApproverPath
	if v.Encrypted {
		pkgs = append(pkgs, "cryptsetup", "clevis", "clevis-luks", "clevis-tpm2", "clevis-dracut", "tpm2-tools")
		rk, err := recovery.ParsePublic(c.RecoveryPubPEM)
		if err != nil {
			return v, err
		}
		der, err := x509.MarshalPKIXPublicKey(rk)
		if err != nil {
			return v, err
		}
		// Render the key that was validated, never the operator's bytes (Go and OpenSSL pick different PEM blocks).
		lines := strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))), "\n")
		for i, l := range lines {
			lines[i] = "'" + l + "'"
		}
		v.Early = append(v.Early,
			`test -c /dev/tpmrm0 || { echo "agentbox: no TPM2 (/dev/tpmrm0): enable it in firmware or use --encryption=none" >&2; exit 1; }`,
			`umask 077 && tr -dc 0-9 </dev/urandom | head -c 48 > /run/agentbox-luks.key && [ "$(wc -c < /run/agentbox-luks.key)" -eq 48 ]`,
			"printf '%s\\n' "+strings.Join(lines, " ")+" > /run/agentbox-recovery.pub")
	}
	switch c.Encryption {
	case EncTPM2:
		// No PCR policy: PCR 7 adds nothing against the documented threats (signed live media reproduces it) and breaks
		// unattended unlock on SBAT/dbx/Secure Boot changes; clevis 20 also defaults pcr_bank to sha1.
		v.ClevisPin, v.ClevisConfig = "tpm2", `{}`
		v.DracutModules += " systemd-cryptsetup clevis clevis-pin-tpm2"
		v.InitrdFiles += " systemd-cryptsetup clevis-luks-askpass clevis-decrypt-tpm2"
	case EncTPM2Tang:
		// The tang pin ships in the core `clevis` package (no separate clevis-tang binary package in resolute).
		cfg, err := json.Marshal(map[string]any{
			"t": 2,
			"pins": map[string]any{
				"tpm2": map[string]string{},
				"tang": []map[string]string{{"url": c.TangURL, "thp": c.TangThp}},
			},
		})
		if err != nil {
			return v, err
		}
		v.ClevisPin, v.ClevisConfig = "sss", string(cfg)
		v.KernelArgs += " ip=dhcp rd.neednet=1" // Tang must be reachable from the initramfs
		v.DracutModules += " systemd-cryptsetup clevis clevis-pin-sss clevis-pin-tpm2 clevis-pin-tang"
		v.InitrdFiles += " systemd-cryptsetup clevis-luks-askpass clevis-decrypt-sss clevis-decrypt-tpm2 clevis-decrypt-tang"
	}
	v.Packages = strings.Join(pkgs, ", ")
	return v, nil
}

// installs are the installs that a seed without a DiskSerial holds, one for each kind of PC: ask.sh takes the one that fits.
func (c *Config) installs() []Config {
	encs := []string{c.Encryption}
	if c.Encryption == EncAuto {
		encs = []string{EncTPM2, EncNone}
	}
	var l []Config
	for _, boot := range []string{"uefi", "bios"} {
		for _, enc := range encs {
			i := *c
			i.DiskSerial, i.Boot, i.Encryption = diskMark, boot, enc
			l = append(l, i)
		}
	}
	return l
}

// Render validates c and returns the autoinstall user-data.
func Render(c *Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	t, err := template.New("user-data").Option("missingkey=error").Funcs(template.FuncMap{
		"json": func(s string) (string, error) { b, err := json.Marshal(s); return string(b), err },
	}).Parse(userDataTmpl)
	if err != nil {
		return nil, err
	}
	part := func(name string, v any) ([]byte, error) {
		var buf bytes.Buffer
		err := t.ExecuteTemplate(&buf, name, v)
		return buf.Bytes(), err
	}
	if c.DiskSerial != "" {
		v, err := c.view()
		if err != nil {
			return nil, err
		}
		return part("user-data", v)
	}
	type install struct{ Name, YAML, Early string }
	ask := struct {
		Encryption, Ask, InstallError string
		Installs                      []install
	}{Encryption: c.Encryption, Ask: askDisk, InstallError: installError}
	for _, i := range c.installs() {
		v, err := i.view()
		if err != nil {
			return nil, err
		}
		y, err := part("autoinstall", v)
		if err != nil {
			return nil, err
		}
		// each early command in a shell of its own, as the installer runs them, and the first that fails ends the install
		early := "(\n" + strings.Join(v.Early, "\n) || exit 1\n(\n") + "\n) || exit 1\n"
		ask.Installs = append(ask.Installs, install{i.Boot + "-" + i.Encryption, string(y), early})
	}
	return part("ask", ask)
}

// WriteNoCloud writes user-data and meta-data into dir, private to the operator (user-data holds the password hash).
func WriteNoCloud(c *Config, dir string, now time.Time) error {
	ud, err := Render(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := recovery.PrivateDir(dir); err != nil {
		return err
	}
	md := fmt.Sprintf("instance-id: agentbox-%s-%d\n", c.Hostname, now.Unix())
	for name, b := range map[string][]byte{"user-data": ud, "meta-data": []byte(md)} {
		f, err := os.CreateTemp(dir, "."+name+"-*") // O_EXCL, mode 0600, never follows a planted symlink
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			os.Remove(f.Name())
			return err
		}
		if err := f.Close(); err != nil {
			os.Remove(f.Name())
			return err
		}
		if err := os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
			os.Remove(f.Name())
			return err
		}
	}
	return nil
}

// BuildCidataISO packs dir (user-data, meta-data) into a NoCloud "cidata" ISO with xorriso.
func BuildCidataISO(dir, out string) error {
	// the ISO decides the admin password hash, SSH keys and release: no other local user may swap it before it is copied.
	// Clean: the check, the temp file and the rename then all name one directory, also for a path with a link/.. in it
	out = filepath.Clean(out)
	if err := recovery.SafeDirs("--iso "+out, filepath.Dir(out)); err != nil {
		return err
	}
	x, err := exec.LookPath("xorriso")
	if err != nil {
		return errors.New("xorriso not found (brew install xorriso / apt install xorriso)")
	}
	// a rename would replace a device node or symlink at out instead of writing through it
	if fi, err := os.Lstat(out); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("--iso %s: not a regular file; write the ISO to a file, then copy it to the stick", out)
	}
	// The ISO carries the password hash too. xorriso creates -o under the umask but keeps an existing file's mode, so it
	// fills this 0600 file; the rename gives out a fresh inode that no reader of an earlier seed.iso holds open.
	f, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+"-*")
	if err != nil {
		return err
	}
	f.Close()
	defer os.Remove(f.Name()) // a failed build leaves no partial ISO; a no-op once renamed
	cmd := exec.Command(x, "-no_rc", "-as", "mkisofs", "-quiet", "-o", f.Name(), "-V", "cidata", "-J", "-r",
		filepath.Join(dir, "user-data"), filepath.Join(dir, "meta-data"))
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("xorriso: %v: %s", err, bytes.TrimSpace(msg))
	}
	return os.Rename(f.Name(), out)
}
