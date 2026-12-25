// Package sockets is the §2.1 socket inventory as code (ARCHITECTURE.md §2.1, A-arch-runtime-network-07): every
// runtime dir, Unix socket and FIFO, and the one plain file beside them, declared once with its owner, group, mode and
// creator. It generates the release's tmpfiles.d/agentbox.conf, ntfy's tmpfiles and the systemd .socket units
// (go test ./internal/sockets -update), and Check compares a live box with it (agentbox sockets check).
package sockets

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/user"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"agentbox/internal/llm"
)

// Creators that make an entry at boot or install, so Check requires it.
const (
	Tmpfiles     = "tmpfiles.d/agentbox.conf"           // the release's, installed as /usr/lib/tmpfiles.d/agentbox.conf
	NtfyTmpfiles = "/etc/tmpfiles.d/agentbox-ntfy.conf" // written by reconcile once the ntfy package (and _ntfy) is in
)

// Entry is one path, or one TCP listener. A path, owner or group with <name> parts is a template (per task, agent or
// app): Check matches live entries against it but never requires one.
type Entry struct {
	Path        string      // the path, or a TCP listener's address, 127.0.0.1:<port> (TCP)
	Type        fs.FileMode // fs.ModeDir, fs.ModeSocket, fs.ModeNamedPipe, or 0: a plain file; a TCP listener is a socket
	User, Group string      // a TCP listener has only its owner, PID 1's root
	Mode        uint32      // permission bits plus setgid
	By          string      // Tmpfiles, NtfyTmpfiles, a .socket unit, or the process that makes it at runtime
	Peers       string      // who may connect (§2.1 "Allowed peers")
	// .socket units only
	Service, FDName string
	RemoveOnStop    bool
	// Condition is a path PID 1 binds the socket only once it exists (ConditionPathExists=): until then the socket is
	// not there, and Check doesn't require it. NoPeerCred: the service checks no peer, so the owner, group and mode are
	// the socket's only gate (systemd-socket-proxyd).
	Condition  string
	NoPeerCred bool
}

// Unit is the entry's .socket unit, or "" if PID 1 doesn't bind it.
func (e Entry) Unit() string {
	if strings.HasSuffix(e.By, ".socket") {
		return e.By
	}
	return ""
}

// TCP says e is a TCP listener: its Path is the address it listens on, not a path.
func (e Entry) TCP() bool { return !strings.HasPrefix(e.Path, "/") }

func (e Entry) required() bool {
	return !templated(e.Path) && (e.By == Tmpfiles || e.By == NtfyTmpfiles || e.Unit() != "")
}

// unmet says e's unit has a condition that root's tree doesn't meet, so PID 1 never bound e there.
func (e Entry) unmet(root string) bool {
	if e.Condition == "" {
		return false
	}
	_, err := os.Stat(root + e.Condition)
	return err != nil
}

var svcUser = map[string]string{"gate": "agentbox", "proxy": "agentbox-proxy", "keys": "agentbox-keys", "git": "agentbox-git"}

// Inventory is §2.1. Entries whose service isn't built yet name their creator in By but have no unit, so nothing
// generates them and Check doesn't require them; they get a unit here when their service lands.
func Inventory() []Entry {
	d, s := fs.ModeDir, fs.ModeSocket
	inv := []Entry{
		// the table gives admin.sock's dir only "0750"; agentbox-admin members must traverse it
		{Path: "/run/agentbox", Type: d, User: "root", Group: "agentbox-admin", Mode: 0o750, By: Tmpfiles},
		{Path: "/run/agentbox/admin.sock", Type: s, User: "root", Group: "agentbox-admin", Mode: 0o660, By: "agentboxd's .socket unit (not built yet)", Peers: "humans in agentbox-admin"},
		{Path: "/run/agentbox-rootd", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		{Path: "/run/agentbox-rootd/rootd.sock", Type: s, User: "agentbox", Group: "agentbox", Mode: 0o600, By: "agentbox-rootd-gate.socket", Peers: "agentboxd's forwarded task ops, uid agentbox only", Service: "agentbox-rootd.service", FDName: "rootd"},
		{Path: "/run/agentbox-rootd/rootd-admin.sock", Type: s, User: "root", Group: "agentbox-admin", Mode: 0o660, By: "agentbox-rootd-admin.socket", Peers: "Admin ops for root and agentbox-admin members", Service: "agentbox-rootd.service", FDName: "admin"},
		// §9: only rootd can set +a and +i, so rootd serves audit.Files to auditd here
		{Path: "/run/agentbox-rootd/audit-seal.sock", Type: s, User: "root", Group: "agentbox-audit", Mode: 0o660, By: "agentbox-audit-seal.socket", Peers: "audit.create and audit.seal from agentbox-auditd only (§9)", Service: "agentbox-rootd.service", FDName: "audit-seal"},
		{Path: "/run/agentbox-rootd-approve", Type: d, User: "root", Group: "agentbox-approve", Mode: 0o750, By: Tmpfiles},
		// approvald's one channel to rootd: three calls, uid agentbox-approve only (§5.4)
		{Path: "/run/agentbox-rootd-approve/approve.sock", Type: s, User: "root", Group: "agentbox-approve", Mode: 0o660, By: "agentbox-rootd-approve.socket",
			Peers: "approvald's three calls, from uid agentbox-approve only", Service: "agentbox-rootd.service", FDName: "approve"},
		{Path: "/run/agentbox-audit", Type: d, User: "agentbox-audit", Group: "agentbox-audit", Mode: 0o711, By: Tmpfiles},
		{Path: "/var/lib/agentbox/audit", Type: d, User: "agentbox-audit", Group: "agentbox-audit", Mode: 0o750, By: Tmpfiles}, // §9 chain
		// install.sh makes it 0711 too; here, so the dirs below never leave it 0755 at boot
		{Path: "/var/lib/agentbox/control", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		// the brokers' encrypted credentials (#108): only root reads them: rootd, which writes and checks them, and
		// systemd's executor, which decrypts them for each unit's LoadCredentialEncrypted=
		{Path: "/var/lib/agentbox/control/credstore.encrypted", Type: d, User: "root", Group: "root", Mode: 0o700, By: Tmpfiles},
		{Path: "/var/lib/agentbox/control/credstore.encrypted/keys", Type: d, User: "root", Group: "root", Mode: 0o700, By: Tmpfiles},
		{Path: "/var/lib/agentbox/control/credstore.encrypted/git", Type: d, User: "root", Group: "root", Mode: 0o700, By: Tmpfiles},
		// keys' spend ledger (§6.3)
		{Path: "/var/lib/agentbox/keys", Type: d, User: "agentbox-keys", Group: "agentbox-keys", Mode: 0o700, By: Tmpfiles},
		{Path: "/run/agentbox-witness", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		{Path: "/run/agentbox-witness/t", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		{Path: "/run/agentbox-witness/t/<task>", Type: d, User: "root", Group: "ag-<agent>", Mode: 0o750, By: "rootd (task.start)"},
		{Path: "/run/agentbox-witness/t/<task>/witness", Type: fs.ModeNamedPipe, User: "root", Group: "ag-<agent>", Mode: 0o620, By: "rootd (task.start)", Peers: "written by the task's agent, read by rootd (§5.6)"},
		// #898: while it is there, systemd starts no unit that has quota.FenceAssert
		{Path: "/run/agentbox-gate/quota-fence", User: "root", Group: "root", Mode: 0o600, By: "rootd (while the quota fence is up)"},
		// §2.1 gives the llm and app dirs no owner or mode: each llm dir lets only its peer group traverse it, and
		// /run/agentbox-apps holds rootd's per-app dirs, like /run/agentbox-<svc>/t
		{Path: "/run/agentbox-llm", Type: d, User: "agentbox-llm", Group: "agentbox-keys", Mode: 0o750, By: Tmpfiles},
		{Path: "/run/agentbox-llm-decide", Type: d, User: "agentbox-llm-decide", Group: "agentbox", Mode: 0o750, By: Tmpfiles},
		{Path: "/run/agentbox-apps", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		{Path: "/run/agentbox-apps/<m>", Type: d, User: "root", Group: "root", Mode: 0o711, By: "rootd (app start)"},
		// each local LLM instance's one way in (#287): socket-proxyd in the instance's network namespace forwards it,
		// and PID 1 binds it only once the pinned model is in place
		{Path: "/run/agentbox-llm/llama.sock", Type: s, User: "agentbox-llm", Group: "agentbox-keys", Mode: 0o660, By: "agentbox-llm-proxy@task.socket",
			Peers: "agentbox-keys only, for the task instance agentbox-llm@task", Service: "agentbox-llm-proxy@task.service", FDName: "llama",
			RemoveOnStop: true, Condition: llm.Model, NoPeerCred: true},
		{Path: "/run/agentbox-llm-decide/llama.sock", Type: s, User: "agentbox-llm-decide", Group: "agentbox", Mode: 0o660, By: "agentbox-llm-proxy@decide.socket",
			Peers: "agentbox only, for decide's instance agentbox-llm@decide", Service: "agentbox-llm-proxy@decide.service", FDName: "llama",
			RemoveOnStop: true, Condition: llm.Model, NoPeerCred: true},
		// the pinned model (#287): root's models dir, which only the fetch's root step writes, and the stage dir that
		// agentbox-model, the fetch's own user, owns and nothing else of
		{Path: llm.ModelsDir, Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
		{Path: llm.StageDir, Type: d, User: llm.FetchUser, Group: llm.FetchUser, Mode: 0o700, By: Tmpfiles},
		{Path: "/run/agentbox-apps/<m>/in", Type: d, User: "app-<m>", Group: "agentbox-ingress", Mode: 0o2750, By: "rootd (app start)"},
		// §2.1 names no owner: a rootless pod's shim may bind it as an unmapped subuid; the setgid group and 0660 gate it
		{Path: "/run/agentbox-apps/<m>/in/in.sock", Type: s, User: "<shim>", Group: "agentbox-ingress", Mode: 0o660, By: "the app's pod shim", Peers: "agentbox-ingress"},
		{Path: "/run/agentbox-apps/<m>/egress", Type: d, User: "agentbox-proxy", Group: "app-<m>", Mode: 0o2750, By: "rootd (app start)"},
		{Path: "/run/agentbox-apps/<m>/egress/egress.sock", Type: s, User: "agentbox-proxy", Group: "app-<m>", Mode: 0o660, By: "agentbox-proxy", Peers: "app-<m>"},
		// ntfy only chmods its socket and never chowns it, so the setgid dir gives the socket its group
		{Path: "/run/ntfy", Type: d, User: "_ntfy", Group: "agentbox-notify", Mode: 0o2750, By: NtfyTmpfiles},
		{Path: "/run/ntfy/ntfy.sock", Type: s, User: "_ntfy", Group: "agentbox-notify", Mode: 0o660, By: "ntfy (listen-unix)", Peers: "agentbox, rootd, ntfy-tcp proxy"},
		{Path: "/var/lib/ntfy", Type: d, User: "_ntfy", Group: "_ntfy", Mode: 0o750, By: NtfyTmpfiles},
		// the ntfy front (§2 ntfy, §5.4 Origin isolation): tailscale serve's :8443 proxies here, and the front relays each
		// connection to ntfy's socket. The firewall's port_allow lets only uid 0, tailscaled's, connect (§6.1).
		{Path: "127.0.0.1:43200", Type: s, User: "root", By: "agentbox-ntfy-front.socket", Peers: "tailscale serve's :8443 for the phone, uid 0 only",
			Service: "agentbox-ntfy-front.service", FDName: "ntfy-front"},
		// each live app M's way in (§2.1): PID 1 binds 127.0.0.1:45000+M for agentbox-ingress@M, which relays to the
		// shim's in.sock; port_allow lets only uid 0 and the agentbox-admin members connect (§6.1). The template names
		// no address: agentbox-accounts.service writes each instance's drop-in.
		{Path: "127.0.0.1:<45000+m>", Type: s, User: "root", By: "agentbox-ingress@.socket", Peers: "app M's way in, for root and the agentbox-admin members",
			Service: "agentbox-ingress@.service", FDName: "ingress"},
		// approvald, the phone's review page (§5.4 Phone flow): tailscale serve's :443 proxies here, and only uid 0,
		// tailscaled's, may connect (§6.1 port_allow)
		{Path: "127.0.0.1:43100", Type: s, User: "root", By: "agentbox-approvald.socket", Peers: "tailscale serve's :443 for the phone's review page, uid 0 only",
			Service: "agentbox-approvald.service", FDName: "approvald"},
	}
	for _, p := range []struct{ name, group string }{{"rootd", "root"}, {"agentboxd", "agentbox"}, {"proxy", "agentbox-proxy"}, {"keys", "agentbox-keys"}, {"git", "agentbox-git"}} {
		inv = append(inv, Entry{Path: "/run/agentbox-audit/" + p.name + ".sock", Type: s, User: "agentbox-audit", Group: p.group, Mode: 0o660,
			By: "agentbox-auditd-" + p.name + ".socket", Peers: p.name + "'s producer socket for agentbox-auditd", Service: "agentbox-auditd.service", FDName: p.name, RemoveOnStop: true})
	}
	for _, v := range []string{"proxy", "keys", "git"} {
		inv = append(inv, Entry{Path: "/run/agentbox-rootd/resolve-" + v + ".sock", Type: s, User: "root", Group: "agentbox-" + v, Mode: 0o660,
			By: "agentbox-rootd-resolve-" + v + ".socket", Peers: "Resolution requests from agentbox-" + v + " only (§6.3)", Service: "agentbox-rootd.service", FDName: "resolve-" + v})
	}
	for _, v := range []string{"gate", "proxy", "keys", "git"} {
		r := "/run/agentbox-" + v
		svc := Entry{Path: "/run/agentbox-rootd/svc-" + v + ".sock", Type: s, User: svcUser[v], Group: "root", Mode: 0o600,
			By: "agentbox-" + v + "'s .socket unit (not built yet)", Peers: "uid 0 only: task registration and revocation"}
		switch v {
		case "gate":
			svc.By, svc.Service, svc.FDName, svc.RemoveOnStop = "agentboxd-svc-gate.socket", "agentboxd.service", "svc-gate", true
		case "proxy":
			svc.By, svc.Service, svc.FDName, svc.RemoveOnStop = "agentbox-proxy-svc.socket", "agentbox-proxy.service", "svc-proxy", true
		case "keys":
			svc.By, svc.Service, svc.FDName, svc.RemoveOnStop = "agentbox-keys-svc.socket", "agentbox-keys.service", "svc-keys", true
		case "git":
			svc.By, svc.Service, svc.FDName, svc.RemoveOnStop = "agentbox-git-svc.socket", "agentbox-git.service", "svc-git", true
		}
		inv = append(inv, svc,
			Entry{Path: r, Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
			Entry{Path: r + "/t", Type: d, User: "root", Group: "root", Mode: 0o711, By: Tmpfiles},
			Entry{Path: r + "/t/<task>", Type: d, User: svcUser[v], Group: "ag-<agent>", Mode: 0o2750, By: "rootd (task.start)"},
			Entry{Path: r + "/t/<task>/" + v + ".sock", Type: s, User: svcUser[v], Group: "ag-<agent>", Mode: 0o660, By: "agentbox-" + v + " (umask 0117)", Peers: "the task's agent uid"})
	}
	sort.Slice(inv, func(i, j int) bool { return inv[i].Path < inv[j].Path })
	return inv
}

// TmpfilesLines is the tmpfiles.d body for one creator: one d line per dir, in inventory order.
func TmpfilesLines(inv []Entry, by string) string {
	var b strings.Builder
	for _, e := range inv {
		if e.By == by && e.Type == fs.ModeDir {
			fmt.Fprintf(&b, "d %s %04o %s %s -\n", e.Path, e.Mode, e.User, e.Group)
		}
	}
	return b.String()
}

// Files is every file the inventory generates in the repo, by repo-relative path.
func Files(inv []Entry) map[string]string {
	out := map[string]string{Tmpfiles: `# agentbox runtime and state dirs (ARCHITECTURE.md §2.1, §9), installed as /usr/lib/tmpfiles.d/agentbox.conf. Never
# RuntimeDirectory=: systemd deletes those when the unit stops. 0711 allows traversal, not listing.
# Generated from internal/sockets: go test ./internal/sockets -update
` + TmpfilesLines(inv, Tmpfiles)}
	mode := map[string]uint32{}
	for _, e := range inv {
		mode[e.Path] = e.Mode
	}
	for _, e := range inv {
		if e.Unit() == "" {
			continue
		}
		if e.TCP() {
			out["systemd/"+e.Unit()] = tcpUnit(e)
			continue
		}
		// DirectoryMode= matters only if tmpfiles hasn't run; keep it the dir's inventory mode anyway
		var b strings.Builder
		gate := "; the service checks SO_PEERCRED on every connection"
		if e.NoPeerCred {
			gate = ", its only gate: the proxy behind it checks no peer"
		}
		fmt.Fprintf(&b, "# %s (ARCHITECTURE.md §2.1).\n# PID 1 binds it with this owner and mode%s.\n", e.Peers, gate)
		b.WriteString("# Generated from internal/sockets: go test ./internal/sockets -update\n[Unit]\n")
		fmt.Fprintf(&b, "Description=agentbox socket %s\n", e.Path)
		if e.Condition != "" {
			fmt.Fprintf(&b, "ConditionPathExists=%s\n", e.Condition)
		}
		fmt.Fprintf(&b, "\n[Socket]\nListenStream=%s\nSocketUser=%s\nSocketGroup=%s\nSocketMode=%04o\nDirectoryMode=%04o\n",
			e.Path, e.User, e.Group, e.Mode, mode[path.Dir(e.Path)])
		fmt.Fprintf(&b, "FileDescriptorName=%s\nService=%s\n", e.FDName, e.Service)
		if e.RemoveOnStop {
			b.WriteString("RemoveOnStop=yes\n")
		}
		b.WriteString("\n[Install]\nWantedBy=sockets.target\n")
		out["systemd/"+e.Unit()] = b.String()
	}
	return out
}

// tcpUnit is a TCP entry's .socket unit. PID 1 binds it only once the firewall is up: until then nothing keeps other
// uids from connecting (§6.1 port_allow). Requires= also stops the socket while a repair restarts the firewall, so it
// has no start limit. A template's instances get their address from a drop-in, and their service is the instance's.
func tcpUnit(e Entry) string {
	if templated(e.Path) {
		return fmt.Sprintf(`# %s (ARCHITECTURE.md §2.1).
# PID 1 binds it after the firewall, whose port_allow set lets only the uids it names connect (§6.1). Each live
# app's instance gets its address, %s, from a drop-in, and its start at boot from a link in
# sockets.target.wants: agentbox-accounts.service writes both. No install section: a template has no instance to enable.
# Generated from internal/sockets: go test ./internal/sockets -update
[Unit]
Description=agentbox socket %%i
Requires=agentbox-firewall.service
After=agentbox-firewall.service
# each restart of the firewall restarts it: past systemd's limit of 5 starts in 10 s it would stay down
StartLimitIntervalSec=0

[Socket]
FileDescriptorName=%s
`, e.Peers, e.Path, e.FDName)
	}
	return fmt.Sprintf(`# %s (ARCHITECTURE.md §2.1).
# PID 1 binds it after the firewall, whose port_allow set lets only the uids it names connect (§6.1).
# Generated from internal/sockets: go test ./internal/sockets -update
[Unit]
Description=agentbox socket %s
Requires=agentbox-firewall.service
After=agentbox-firewall.service
# each restart of the firewall restarts it: past systemd's limit of 5 starts in 10 s it would stay down
StartLimitIntervalSec=0

[Socket]
ListenStream=%s
FileDescriptorName=%s
Service=%s

[Install]
WantedBy=sockets.target
`, e.Peers, e.Path, e.Path, e.FDName, e.Service)
}

var tmpl = regexp.MustCompile(`<[^>]+>`)

func templated(s string) bool { return strings.Contains(s, "<") }

// bind matches s against pattern, where a <name> is one path element or one name. A name bound in b must take its
// bound value, so a per-task socket's group is its dir's; the result adds the names bound here.
func bind(pattern, s string, b map[string]string) (map[string]string, bool) {
	// a live name that is not UTF-8 matches nothing: bound into the next pattern, it would make that regexp panic
	if !utf8.ValidString(pattern) || !utf8.ValidString(s) {
		return nil, false
	}
	for _, v := range b {
		if !utf8.ValidString(v) {
			return nil, false
		}
	}
	re, last, names := "^", 0, []string{}
	for _, ix := range tmpl.FindAllStringIndex(pattern, -1) {
		re += regexp.QuoteMeta(pattern[last:ix[0]])
		if v, ok := b[pattern[ix[0]:ix[1]]]; ok {
			re += regexp.QuoteMeta(v)
		} else {
			re += "([^/]+)"
			names = append(names, pattern[ix[0]:ix[1]])
		}
		last = ix[1]
	}
	m := regexp.MustCompile(re + regexp.QuoteMeta(pattern[last:]) + "$").FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	out := maps.Clone(b)
	if out == nil {
		out = map[string]string{}
	}
	for i, n := range names {
		if v, ok := out[n]; ok && v != m[i+1] {
			return nil, false
		}
		out[n] = m[i+1]
	}
	return out, true
}

// fill puts b's values into pattern's bound names.
func fill(pattern string, b map[string]string) string {
	return tmpl.ReplaceAllStringFunc(pattern, func(n string) string {
		if v, ok := b[n]; ok {
			return v
		}
		return n
	})
}

var lstat = os.Lstat // a test hook: a per-task dir can go between ReadDir and Lstat

// Check compares the tree under root ("/" on the box) with inv, one line per mismatch: a required entry missing, a
// wrong type, mode, owner or group, or anything inside an inventory dir under /run that the inventory doesn't name.
// A TCP entry must be the one LISTEN socket on its port, with its owner; its proc/net files are under root too.
func Check(root string, inv []Entry) []string {
	root = strings.TrimRight(root, "/")
	var bad []string
	if slices.ContainsFunc(inv, Entry.TCP) {
		ls, err := tcpListeners(root)
		for _, e := range inv {
			switch {
			case !e.TCP():
			case err != nil:
				bad = append(bad, fmt.Sprintf("%s: %v", e.Path, err))
			case templated(e.Path):
				bad = append(bad, checkTCPTemplate(e, ls)...)
			default:
				bad = append(bad, checkTCP(e, ls)...)
			}
		}
		inv = slices.DeleteFunc(slices.Clone(inv), Entry.TCP)
	}
	exact := map[string]bool{}
	for _, e := range inv {
		exact[e.Path] = true
	}
	var walk func(dir string, b map[string]string)
	visit := func(e Entry, p string, fi fs.FileInfo, b map[string]string) {
		nb, msgs := compare(e, p, fi, b)
		bad = append(bad, msgs...)
		if e.Type == fs.ModeDir && fi.IsDir() && strings.HasPrefix(p, "/run/") {
			walk(p, nb)
		}
	}
	walk = func(dir string, b map[string]string) {
		des, err := os.ReadDir(root + dir)
		if errors.Is(err, fs.ErrNotExist) {
			return // a task or app stopped after its dir was checked
		}
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", dir, err))
			return
		}
		for _, de := range des {
			p := dir + "/" + de.Name()
			if exact[p] {
				continue // checked as its own entry
			}
			i := slices.IndexFunc(inv, func(e Entry) bool {
				_, ok := bind(e.Path, p, b)
				return templated(e.Path) && ok
			})
			if i < 0 {
				bad = append(bad, p+": not in the inventory")
				continue
			}
			fi, err := lstat(root + p)
			switch {
			case errors.Is(err, fs.ErrNotExist): // gone since ReadDir
			case err != nil:
				bad = append(bad, fmt.Sprintf("%s: %v", p, err))
			default:
				visit(inv[i], p, fi, b)
			}
		}
	}
	for _, e := range inv {
		if templated(e.Path) {
			continue
		}
		fi, err := lstat(root + e.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist) && (!e.required() || e.unmet(root)):
		case err != nil:
			bad = append(bad, fmt.Sprintf("%s: %v (made by %s)", e.Path, err, e.By))
		default:
			visit(e, e.Path, fi, nil)
		}
	}
	return bad
}

// listener is one TCP socket in LISTEN state: its local address and its owner's uid.
type listener struct {
	addr netip.AddrPort
	uid  string
}

// tcpListeners reads every LISTEN socket from root's proc/net/tcp and tcp6 (none without IPv6).
func tcpListeners(root string) ([]listener, error) {
	var out []listener
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(root + f)
		if errors.Is(err, fs.ErrNotExist) && f == "/proc/net/tcp6" {
			continue
		}
		if err != nil {
			return nil, err
		}
		for i, l := range strings.Split(string(b), "\n") {
			fs := strings.Fields(l)
			if i == 0 || len(fs) < 8 || fs[3] != "0A" { // the header line; 0A is TCP_LISTEN
				continue
			}
			a, err := procAddr(fs[1])
			if err != nil {
				return nil, fmt.Errorf("%s line %d: %v", f, i+1, err)
			}
			out = append(out, listener{a, fs[7]})
		}
	}
	return out, nil
}

// procAddr parses a proc/net/tcp local address, hex address:port. The kernel prints each 32-bit word of the address
// as a number in host byte order, and the port as a number.
func procAddr(s string) (netip.AddrPort, error) {
	h, p, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(h)
	port, perr := strconv.ParseUint(p, 16, 16)
	if err != nil || perr != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.AddrPort{}, fmt.Errorf("bad local address %q", s)
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	a, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a, uint16(port)), nil
}

// checkTCP checks a TCP entry: exactly one LISTEN socket on its address, owned by its user, and no other on its port
// (another address, IPv6, or a second socket on the address).
func checkTCP(e Entry, ls []listener) []string {
	want, err := netip.ParseAddrPort(e.Path)
	if err != nil {
		return []string{e.Path + ": not an address and port"}
	}
	var bad []string
	found := false
	for _, l := range ls {
		switch {
		case l.addr.Port() != want.Port():
		case l.addr == want && !found:
			found = true
			if u := userName(l.uid); u != e.User {
				bad = append(bad, fmt.Sprintf("%s: listener owned by %s, want %s", e.Path, u, e.User))
			}
		default:
			bad = append(bad, fmt.Sprintf("%s: another listener on port %d, owned by %s", l.addr, want.Port(), userName(l.uid)))
		}
	}
	if !found && e.required() {
		bad = append(bad, fmt.Sprintf("%s: no listener (made by %s)", e.Path, e.By))
	}
	return bad
}

// reTCPTemplate is a templated listener: an address and <base+m>, one port per app M, base+1 to base+999.
var reTCPTemplate = regexp.MustCompile(`^(127\.0\.0\.1):<([0-9]+)\+m>$`)

// checkTCPTemplate checks every listener on a templated entry's ports, which no instance needs: each must be on the
// entry's address and owned by its user, PID 1's root.
func checkTCPTemplate(e Entry, ls []listener) []string {
	m := reTCPTemplate.FindStringSubmatch(e.Path)
	if m == nil {
		return []string{e.Path + ": not an address and <base+m>"}
	}
	base, _ := strconv.Atoi(m[2])
	var bad []string
	for _, l := range ls {
		if p := int(l.addr.Port()); p > base && p <= base+999 {
			if l.addr.Addr().String() != m[1] || userName(l.uid) != e.User {
				bad = append(bad, fmt.Sprintf("%s: a listener owned by %s on an app's ingress port, want %s on %s", l.addr, userName(l.uid), e.User, m[1]))
			}
		}
	}
	return bad
}

// userName is uid's user name, or uid itself if no user has it.
func userName(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return uid
}

// compare checks one live path against its entry, with b the names its parent dirs bound, and returns b plus the
// names this entry binds.
func compare(e Entry, p string, fi fs.FileInfo, b map[string]string) (map[string]string, []string) {
	if fi.Mode().Type() != e.Type {
		return b, []string{fmt.Sprintf("%s: type %v, want %v", p, fi.Mode().Type(), e.Type)}
	}
	st := fi.Sys().(*syscall.Stat_t)
	var bad []string
	if m := uint32(st.Mode) & 0o7777; m != e.Mode {
		bad = append(bad, fmt.Sprintf("%s: mode %04o, want %04o", p, m, e.Mode))
	}
	u, g := strconv.Itoa(int(st.Uid)), strconv.Itoa(int(st.Gid))
	if x, err := user.LookupId(u); err == nil {
		u = x.Username
	}
	if x, err := user.LookupGroupId(g); err == nil {
		g = x.Name
	}
	nb, ok := bind(e.Path, p, b)
	if ok {
		nb, ok = bind(e.User, u, nb)
	}
	if ok {
		nb, ok = bind(e.Group, g, nb)
	}
	if !ok {
		return b, append(bad, fmt.Sprintf("%s: owner %s:%s, want %s:%s", p, u, g, fill(e.User, b), fill(e.Group, b)))
	}
	return nb, bad
}
