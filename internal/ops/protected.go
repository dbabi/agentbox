package ops

import (
	"path"
	"slices"
	"strings"
)

// The signed apt origins an OS closure may come from (ARCHITECTURE.md §3.3, #739). An origin is "the suite plus the key
// that signed its Release file, not the label string": each entry of a closure binds its origin's Suite and Key, and
// rootd checks each InRelease with gpgv against the Key here, never against a keyring alone. The release's apt/ files
// (sources.list.<arch>, preferences and the keyrings in trusted.gpg.d) say the same, and a test holds them to this table.
// Changing it needs a new agentbox release.

// The fingerprints, 40 uppercase hex digits as gpgv prints them.
const (
	UbuntuArchiveKey = "F6ECB3762474EDA9D21B7022871920D1991BC93C" // Ubuntu Archive Automatic Signing Key (2018)
	TailscaleKey     = "2596A99EAAB33821893C0A79458CA832957F5868" // Tailscale Inc. (Package repository signing key)
)

// Origin is one signed apt source: its <archive>/<suite>, the primary key that signs its InRelease and the keyring in
// the release's apt/ that holds it, its components, its URI on each architecture, and for a vendor's repository the only
// packages it may give.
type Origin struct {
	Suite      string            // <archive>/<suite>, as a closure's entries and lists bind it
	Key        string            // the primary key's fingerprint
	Keyring    string            // under the release's apt/
	URI        map[string]string // by Debian architecture
	Components []string
	Only       []string // the packages it may give; nil: any
}

// Dist is the origin's suite as apt names it, its Suite after the archive.
func (o Origin) Dist() string { _, d, _ := strings.Cut(o.Suite, "/"); return d }

var ubuntuComponents = []string{"main", "restricted", "universe", "multiverse"}

// Origins are the release's origins, in the order a file that two of them carry takes its origin from:
// resolute-security first, so a fix that is in both pockets binds as a security update.
var Origins = []Origin{
	{Suite: "ubuntu/resolute-security", Key: UbuntuArchiveKey, Keyring: "trusted.gpg.d/ubuntu-archive.gpg", Components: ubuntuComponents,
		URI: map[string]string{"arm64": "http://ports.ubuntu.com/ubuntu-ports", "amd64": "http://security.ubuntu.com/ubuntu"}},
	{Suite: "ubuntu/resolute-updates", Key: UbuntuArchiveKey, Keyring: "trusted.gpg.d/ubuntu-archive.gpg", Components: ubuntuComponents,
		URI: map[string]string{"arm64": "http://ports.ubuntu.com/ubuntu-ports", "amd64": "http://archive.ubuntu.com/ubuntu"}},
	{Suite: "ubuntu/resolute", Key: UbuntuArchiveKey, Keyring: "trusted.gpg.d/ubuntu-archive.gpg", Components: ubuntuComponents,
		URI: map[string]string{"arm64": "http://ports.ubuntu.com/ubuntu-ports", "amd64": "http://archive.ubuntu.com/ubuntu"}},
	// https: the repository answers http with a redirect to it
	{Suite: "tailscale/resolute", Key: TailscaleKey, Keyring: "trusted.gpg.d/tailscale-archive.gpg", Components: []string{"main"},
		URI:  map[string]string{"arm64": "https://pkgs.tailscale.com/stable/ubuntu", "amd64": "https://pkgs.tailscale.com/stable/ubuntu"},
		Only: []string{"tailscale"}},
}

// The protected floor's lists (ARCHITECTURE.md §3.3, §5.3, #126): what no OS change may take from the box, signed or
// not. internal/rootd/osfloor applies them to a closure and to a unit action, and each build of a generation to the
// units it leaves. No file, flag or budget key changes them, so a change needs a new release, and execute's floorVersion
// re-check refuses a P bound under the old lists. docs/ops.md lists them.

// ProtectedPackages are the packages the box can't run or guard itself without: a name, or a prefix that ends in *.
var ProtectedPackages = []string{
	"linux-image-*", "linux-modules-*", "systemd*", "udev", "dracut*", "grub*", "shim*", "cryptsetup*", "clevis*", "tpm2-tools",
	"nftables", "podman", "crun", "openssh-server", "sudo", "sudo-rs", "coreutils", "rust-coreutils", "coreutils-from-*", "tailscale",
	"minisign", "kdump-tools", "agentbox*", "apt", "btrfs-progs", "uidmap", "dbus-user-session", "git", "ntfy", "llama.cpp-tools", "catatonit",
}

// ProtectedUnits are the system units no OS change may enable, disable, mask or unmask: a name, or a prefix that ends
// in *.
var ProtectedUnits = []string{
	"agentbox*", "nftables.service", "ssh.service", "ssh.socket", "tailscaled.service", "systemd-journald.service", "systemd-resolved.service",
}

// MaskedUnits are the system units the install masks, gen-1's in internal/seed/user-data.tmpl and install.sh's, and no
// OS change may enable or unmask. debug-shell.service is a root shell on tty9 with no login, and in tpm2 mode the disk
// unlocks unattended. apport.service has the kernel run a program as root for each crash, in no slice (#995).
var MaskedUnits = []string{
	"apt-daily.timer", "apt-daily-upgrade.timer", "nftables.service", "snapd.socket", "snapd.service", "snapd.seeded.service",
	"snapd.snap-repair.timer", "lxd-installer.socket", "secureboot-db.service", "grub2-common.service", "grub-initrd-fallback.service",
	"llama-server.service", "debug-shell.service", "apport.service",
}

// MaskedUserUnits are the units install.sh masks for every user's own systemd (#109).
var MaskedUserUnits = []string{"podman-auto-update.service", "podman-auto-update.timer"}

// Listed reports whether one of the lists above names name.
func Listed(list []string, name string) bool {
	return slices.ContainsFunc(list, func(p string) bool { ok, _ := path.Match(p, name); return ok })
}
