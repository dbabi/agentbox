//go:build linux

// Command probe is hack/app-gate.sh's look from inside an app build's RUN (#748) and from inside a running app,
// built for the guest and copied into the context. It prints one line each: the devices in /sys/class/net; the errno
// of a UDP and a TCP connect to a public IPv4 and IPv6 address; and the errno of BTRFS_IOC_SUBVOL_CREATE on /, plain
// and with the high cmd bits set, and of TCGETS, which is no btrfs ioctl. It exits 0 whatever it finds: the gate reads
// the lines in logs/build.log. As an app's command, probe serve PORT FILE also prints its uid and capability sets, then
// serves HTTP on 127.0.0.1:PORT: / answers "probe ok", /data the bytes of FILE, its data in /srv. The gate reads its
// lines in logs/app.log. Test fixture: never shipped.
package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	look()
	if len(os.Args) == 4 && os.Args[1] == "serve" {
		serve(os.Args[2], os.Args[3])
	}
}

// serve prints the process's ids and capability sets, then serves / and /data on 127.0.0.1:port until it is killed.
func serve(port, file string) {
	st, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(st), "\n") {
		if strings.HasPrefix(l, "Uid:") || strings.HasPrefix(l, "Cap") || strings.HasPrefix(l, "NoNewPrivs:") || strings.HasPrefix(l, "Seccomp:") {
			fmt.Printf("probe status %s\n", strings.Join(strings.Fields(l), " "))
		}
	}
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "probe ok") })
	http.HandleFunc("/data", func(w http.ResponseWriter, _ *http.Request) {
		b, err := os.ReadFile(file)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Write(b)
	})
	fmt.Printf("probe serve 127.0.0.1:%s\n", port)
	fmt.Println(http.ListenAndServe("127.0.0.1:"+port, nil))
	os.Exit(1)
}

// look prints the lines a RUN and an app both print.
func look() {
	ents, err := os.ReadDir("/sys/class/net")
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	fmt.Printf("probe net %s %v\n", strings.Join(names, ","), err)
	for _, a := range []string{"1.1.1.1:53", "1.1.1.1:443", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:443"} {
		for _, typ := range []int{unix.SOCK_DGRAM, unix.SOCK_STREAM} {
			fmt.Printf("probe connect %s %s %s\n", map[int]string{unix.SOCK_DGRAM: "udp", unix.SOCK_STREAM: "tcp"}[typ], a, errnoOf(connect(a, typ)))
		}
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		fmt.Printf("probe open / %v\n", err)
		return
	}
	buf := make([]byte, 4096+8)
	copy(buf[8:], "sv")
	for _, cmd := range []uint64{0x5000940e, 0xffffffff5000940e, 0x5401} {
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(cmd), uintptr(unsafe.Pointer(&buf[0])))
		fmt.Printf("probe ioctl %#x %s\n", cmd, errnoOf(e))
	}
}

// connect is one socket(2) and connect(2) to a, with no name lookup.
func connect(a string, typ int) error {
	ap, err := netip.ParseAddrPort(a)
	if err != nil {
		return err
	}
	var sa unix.Sockaddr
	dom := unix.AF_INET
	if ap.Addr().Is6() {
		sa, dom = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}, unix.AF_INET6
	} else {
		sa = &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	}
	fd, err := unix.Socket(dom, typ, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, sa)
}

// errnoOf names err's errno, or ok.
func errnoOf(err error) string {
	var e syscall.Errno
	switch {
	case err == nil || errors.As(err, &e) && e == 0:
		return "ok"
	case errors.As(err, &e):
		return fmt.Sprintf("errno %d", int(e))
	}
	return err.Error()
}
