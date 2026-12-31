// Package seccomp builds seccomp-task.json, the profile every task and attach session runs with (ARCHITECTURE.md §4.2
// "No btrfs ioctls", §10). It starts from podman's default profile, takes the btrfs ioctls out, allows only the sockets
// tasks need, keeps tasks from making namespaces and allows the native architecture only: the release ships the result
// and install.sh puts it at /var/lib/agentbox/control/seccomp-task.json.
//
// common.json is common/pkg/seccomp/seccomp.json from github.com/podman-container-tools/container-libs at commit
// dadba8bfe851c24bc9ee712398fc3406a4e5673f (Apache-2.0), copied unchanged; commonSHA256 pins it. That commit masks the
// socket rules to 32 bits and restricts socketpair, fixes the profile in Ubuntu 26.04's containers-common 0.66.0
// lacks; the distro copy is never read.
package seccomp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
)

//go:embed common.json
var common []byte

// commonSHA256 is the sha256 of common.json as fetched from upstream.
const commonSHA256 = "8f3b8bd95844912349e9d82674ef52ffeaad5782b2c34de739a1010828c36e7c"

// The btrfs ioctl type byte (BTRFS_IOCTL_MAGIC): every subvolume, snapshot, setflags and FICLONE command has it in cmd
// bits 8-15.
const (
	btrfsMagic = 0x94
	eopnotsupp = 95
	typeMask   = 0xff00
)

const (
	eperm       = 1
	einval      = 22
	enosys      = 38
	enoprotoopt = 92
	// int arguments are compared on their low 32 bits: the kernel ignores the rest, so a rule on all 64 bits can be
	// sidestepped with high bits set (socket(0x100000028, ...) is AF_VSOCK).
	low32 = 0xffffffff
	// CLONE_NEWTIME, NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET. clone(2) takes the exit signal in bits
	// 0-7, so it can't ask for CLONE_NEWTIME (0x80).
	cloneNew   = 0x7e020000
	unshareNew = cloneNew | 0x80
)

// sockets are the sockets a task may open: any of AF_UNIX, NETLINK_ROUTE, and of AF_INET and AF_INET6 those that name a type
// and protocol here. Any other family, AF_ALG and AF_VSOCK included, gets the default ENOSYS, and so does any other type or
// protocol: for one that it doesn't have, the kernel starts modprobe as root, outside every slice, so a task could take most
// of the CPU that way (#995). A raw socket needs CAP_NET_RAW, which no task has.
var sockets = []struct {
	family    uint64
	kind      uint64 // the low 4 bits of the type, which has SOCK_NONBLOCK and SOCK_CLOEXEC above them; 0 is any
	protocols []uint64
}{
	{afUnix, 0, nil},
	{afNetlink, 0, []uint64{0}},               // NETLINK_ROUTE
	{afInet, sockStream, []uint64{0, 6, 262}}, // TCP, and MPTCP, which Go asks for when it listens
	{afInet6, sockStream, []uint64{0, 6, 262}},
	{afInet, sockDgram, []uint64{0, 17, 1}}, // UDP, and ICMP for ping
	{afInet6, sockDgram, []uint64{0, 17, 58}},
}

const (
	afUnix     = 1
	afInet     = 2
	afInet6    = 10
	afNetlink  = 16
	sockStream = 1
	sockDgram  = 2
	sockType   = 0xf

	netlinkAudit = 9
)

// TCP_AO_ADD_KEY, an option of a TCP socket, can make the kernel look for a module by a name of the caller's, as keyctl can
// (#995). No level has more than 9 bits, and no option of TCP more than 8.
const (
	solTCP      = 6
	tcpAOAddKey = 38
	levelMask   = 0x1ff
	optionMask  = 0xff
)

// plain names the syscalls Task takes out of the profile's one unconditional allow rule. socketcall and ipc stay out:
// they take their real arguments from memory, which seccomp can't read, so the default ENOSYS is their only rule. keyctl
// stays out too, as in Docker's profile: it can make the kernel look for a module by a name of the caller's (#995).
var plain = []string{"ioctl", "clone", "clone3", "setns", "unshare", "socketcall", "ipc", "copy_file_range", "keyctl", "setsockopt"}

// Path is where install.sh puts the profile and rootd's task launch reads it.
const Path = "/var/lib/agentbox/control/seccomp-task.json"

type Profile struct {
	DefaultAction   string          `json:"defaultAction"`
	DefaultErrnoRet *uint           `json:"defaultErrnoRet,omitempty"`
	DefaultErrno    string          `json:"defaultErrno,omitempty"`
	ArchMap         json.RawMessage `json:"archMap,omitempty"`
	Syscalls        []Syscall       `json:"syscalls"`
}

type Syscall struct {
	Names    []string        `json:"names"`
	Action   string          `json:"action"`
	Args     []Arg           `json:"args"`
	Comment  string          `json:"comment"`
	Includes json.RawMessage `json:"includes,omitempty"`
	Excludes json.RawMessage `json:"excludes,omitempty"`
	ErrnoRet *uint           `json:"errnoRet,omitempty"`
	Errno    string          `json:"errno,omitempty"`
}

// Arg is one condition. For SCMP_CMP_MASKED_EQ, Value is the mask and ValueTwo the datum: (arg & Value) == ValueTwo.
type Arg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

// Task returns seccomp-task.json.
func Task() ([]byte, error) {
	var p Profile
	d := json.NewDecoder(bytes.NewReader(common))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return nil, fmt.Errorf("common.json: %v", err)
	}
	// Upstream's archMap adds x86 and x32 on x86_64 and ARM on arm64. Their syscall numbers differ from the native
	// ones, and 32-bit x86 has socketcall; without them every compat syscall gets the bad-arch action, as in the services.
	p.ArchMap = nil
	for _, name := range plain {
		removed := 0
		for n, s := range p.Syscalls {
			i := slices.Index(s.Names, name)
			if i < 0 || len(bytes.TrimSpace(s.Includes)) > 2 || len(bytes.TrimSpace(s.Excludes)) > 2 {
				continue
			}
			// libseccomp drops a conditional rule when an unconditional one exists for the same syscall, so the rules
			// below work only once the name is gone from every rule without args.
			if s.Action != "SCMP_ACT_ALLOW" || len(s.Args) > 0 {
				return nil, fmt.Errorf("common.json: a %s rule this package doesn't expect: %+v", name, s)
			}
			p.Syscalls[n].Names = slices.Delete(slices.Clone(s.Names), i, i+1)
			removed++
		}
		if removed != 1 {
			return nil, fmt.Errorf("common.json: %d unconditional %s rules, want 1", removed, name)
		}
	}
	// Upstream's socket rules deny a few families; they are replaced by an allowlist.
	theirs := 0
	p.Syscalls = slices.DeleteFunc(p.Syscalls, func(s Syscall) bool {
		if slices.Contains(s.Names, "socket") || slices.Contains(s.Names, "socketpair") {
			theirs++
			return len(s.Names) == 1
		}
		return false
	})
	if theirs == 0 || slices.ContainsFunc(p.Syscalls, func(s Syscall) bool {
		return slices.Contains(s.Names, "socket") || slices.Contains(s.Names, "socketpair")
	}) {
		return nil, fmt.Errorf("common.json: socket rules this package doesn't expect")
	}
	p.Syscalls = append(p.Syscalls, except(deny("ioctl", eopnotsupp, "EOPNOTSUPP", "btrfs ioctls (type 0x94): EOPNOTSUPP",
		Arg{Index: 1, Value: typeMask, ValueTwo: btrfsMagic << 8, Op: "SCMP_CMP_MASKED_EQ"}))...)
	p.Syscalls = append(p.Syscalls, except(deny("setsockopt", enoprotoopt, "ENOPROTOOPT", "setsockopt: no TCP_AO_ADD_KEY, as on a kernel without TCP-AO",
		Arg{Index: 1, Value: levelMask, ValueTwo: solTCP, Op: "SCMP_CMP_MASKED_EQ"},
		Arg{Index: 2, Value: optionMask, ValueTwo: tcpAOAddKey, Op: "SCMP_CMP_MASKED_EQ"}))...)
	for _, s := range sockets {
		args := []Arg{{Index: 0, Value: low32, ValueTwo: s.family, Op: "SCMP_CMP_MASKED_EQ"}}
		comment := fmt.Sprintf("socket: family %d", s.family)
		if s.kind != 0 {
			args = append(args, Arg{Index: 1, Value: sockType, ValueTwo: s.kind, Op: "SCMP_CMP_MASKED_EQ"})
			comment += fmt.Sprintf(", type %d", s.kind)
		}
		if s.protocols == nil {
			p.Syscalls = append(p.Syscalls, allow("socket", comment, args...))
		}
		for _, proto := range s.protocols {
			p.Syscalls = append(p.Syscalls, allow("socket", fmt.Sprintf("%s, protocol %d", comment, proto),
				append(slices.Clone(args), Arg{Index: 2, Value: low32, ValueTwo: proto, Op: "SCMP_CMP_MASKED_EQ"})...))
		}
	}
	// upstream's own rule: without an audit log, groupadd and useradd go on after EINVAL, but stop after ENOSYS, and with them the setup of a
	// package that adds its user, in a workbench's build (#1121)
	p.Syscalls = append(p.Syscalls, deny("socket", einval, "EINVAL", "socket: NETLINK_AUDIT, as on a kernel without audit",
		Arg{Index: 0, Value: low32, ValueTwo: afNetlink, Op: "SCMP_CMP_MASKED_EQ"}, Arg{Index: 2, Value: low32, ValueTwo: netlinkAudit, Op: "SCMP_CMP_MASKED_EQ"}))
	p.Syscalls = append(p.Syscalls,
		allow("socketpair", "socketpair: AF_UNIX only", Arg{Index: 0, Value: low32, ValueTwo: afUnix, Op: "SCMP_CMP_MASKED_EQ"}),
		// flags are arg 0 of clone and unshare on arm64 and amd64, the two architectures agentbox ships
		allow("clone", "clone: no CLONE_NEW* flag", Arg{Index: 0, Value: cloneNew, ValueTwo: 0, Op: "SCMP_CMP_MASKED_EQ"}),
		allow("unshare", "unshare: no CLONE_NEW* flag", Arg{Index: 0, Value: unshareNew, ValueTwo: 0, Op: "SCMP_CMP_MASKED_EQ"}))
	// One EPERM rule per CLONE_NEW* bit: they never overlap the allow rules above.
	for _, name := range []string{"clone", "unshare"} {
		m := uint64(cloneNew)
		if name == "unshare" {
			m = unshareNew
		}
		for bit := uint(0); bit < 32; bit++ {
			if f := uint64(1) << bit; m&f != 0 {
				p.Syscalls = append(p.Syscalls, deny(name, eperm, "EPERM", fmt.Sprintf("%s: CLONE_NEW* flag %#x", name, f),
					Arg{Index: 0, Value: f, ValueTwo: f, Op: "SCMP_CMP_MASKED_EQ"}))
			}
		}
	}
	// glibc and Go fall back to clone on ENOSYS; clone3's flags are in a struct seccomp can't read.
	p.Syscalls = append(p.Syscalls, deny("clone3", enosys, "ENOSYS", "clone3: ENOSYS, so callers fall back to clone"))
	// copy_file_range within one btrfs is a reflink, as FICLONE is: a task could share extents of a file outside its
	// qgroup 1/N (the bind-mounted agentbox binary, /usr), and the next snapshot into 1/N then marks qgroups
	// inconsistent (#205). cp, Go and Python fall back to read and write on ENOSYS. The attach token scan needs both
	// refused too: a quota counts cloned data once, and the scan would read every clone of it (#844).
	p.Syscalls = append(p.Syscalls, deny("copy_file_range", enosys, "ENOSYS", "copy_file_range: ENOSYS, so callers copy the bytes"))
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "\t")
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// except returns no and an allow rule for every other call of its syscall: one for each bit that no compares, for the calls
// that differ in it. seccomp can't ask whether some bits of an argument are not equal.
func except(no Syscall) []Syscall {
	var rules []Syscall
	for _, a := range no.Args {
		for bit := uint(0); bit < 64; bit++ {
			if m := uint64(1) << bit; a.Value&m != 0 {
				rules = append(rules, allow(no.Names[0], fmt.Sprintf("%s: bit %d of argument %d differs from %#x", no.Names[0], bit, a.Index, a.ValueTwo),
					Arg{Index: a.Index, Value: m, ValueTwo: a.ValueTwo&m ^ m, Op: "SCMP_CMP_MASKED_EQ"}))
			}
		}
	}
	return append(rules, no)
}

func allow(name, comment string, args ...Arg) Syscall {
	return Syscall{Names: []string{name}, Action: "SCMP_ACT_ALLOW", Args: args, Comment: comment}
}

func deny(name string, errno uint, errnoName, comment string, args ...Arg) Syscall {
	return Syscall{Names: []string{name}, Action: "SCMP_ACT_ERRNO", ErrnoRet: &errno, Errno: errnoName, Args: args, Comment: comment}
}
