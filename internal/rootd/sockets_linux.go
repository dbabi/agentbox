package rootd

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"agentbox/internal/approvald/wire"
	"agentbox/internal/export"
	"agentbox/internal/rootd/resolve"
)

// listeners takes the sockets systemd passed (sd_listen_fds): every one is a stream AF_UNIX socket named by its unit's
// FileDescriptorName=. rootd binds nothing itself: owner, group and mode come from the .socket units (§2.1). A socket
// set that is wrong comes from the units, so a restart would get it again: ErrRefused.
func listeners() (map[string]*net.UnixListener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, fmt.Errorf("no sockets from systemd (run as agentbox-rootd.service): %w", ErrRefused)
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n < 1 {
		return nil, fmt.Errorf("LISTEN_FDS: no sockets: %w", ErrRefused)
	}
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	if len(names) != n {
		return nil, fmt.Errorf("LISTEN_FDNAMES has %d names for %d sockets: %w", len(names), n, ErrRefused)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		os.Unsetenv(v) // nft and other children must not see them
	}
	out := map[string]*net.UnixListener{}
	for i := 0; i < n; i++ {
		fd := 3 + i
		unix.CloseOnExec(fd)
		name := names[i]
		if name != sockAdmin && name != sockSeal && name != sockGate && name != sockApprove && !(strings.HasPrefix(name, "resolve-") && slices.Contains(resolve.Brokers, name[8:])) {
			return nil, fmt.Errorf("unexpected socket %q: %w", name, ErrRefused)
		}
		ln, err := net.FileListener(os.NewFile(uintptr(fd), name))
		if err != nil {
			return nil, fmt.Errorf("socket %s: %v", name, err)
		}
		ul, ok := ln.(*net.UnixListener)
		if !ok {
			return nil, fmt.Errorf("socket %s is not AF_UNIX: %w", name, ErrRefused)
		}
		out[name] = ul
	}
	return out, nil
}

func peerCred(c *net.UnixConn) (peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var p peer
	var serr error
	err = raw.Control(func(fd uintptr) {
		var uc *unix.Ucred
		if uc, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); serr != nil {
			return
		}
		p.uid, p.pid = uc.Uid, uc.Pid
		p.groups = append(p.groups, uc.Gid)
		buf := make([]uint32, 1024)
		l := uint32(len(buf) * 4)
		if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_PEERGROUPS,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0); e != 0 {
			serr = e
			return
		}
		p.groups = append(p.groups, buf[:l/4]...)
	})
	if err == nil {
		err = serr
	}
	return p, err
}

// allowed is the SO_PEERCRED check for each socket (§2.1): admin takes uid 0 and agentbox-admin members (by the
// peer's own supplementary groups at connect, SO_PEERGROUPS), but never uid agentbox-approve, whatever its groups;
// approve takes only agentbox-approve; resolve-<svc> takes only agentbox-<svc>; seal takes only agentbox-audit; rootd
// (rootd.sock) takes only agentbox. A missing user or group admits nobody.
func allowed(sock string, p peer) bool {
	switch {
	case sock == sockAdmin:
		g, ok := lookupGID("agentbox-admin")
		if a, isA := lookupUID("agentbox-approve"); isA && p.uid == a {
			return false // approvald is never an admin (§2.1), even with agentbox-admin among its groups
		}
		return p.uid == 0 || ok && slices.Contains(p.groups, g)
	case sock == sockApprove:
		u, ok := lookupUID("agentbox-approve")
		return ok && p.uid == u
	case sock == sockSeal:
		u, ok := lookupUID("agentbox-audit")
		return ok && p.uid == u
	case sock == sockGate:
		u, ok := lookupUID("agentbox")
		return ok && p.uid == u
	case strings.HasPrefix(sock, "resolve-"):
		u, ok := lookupUID("agentbox-" + sock[8:])
		return ok && p.uid == u
	}
	return false
}

func (s *server) accept(name string, ln *net.UnixListener) {
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("%s: accept: %v", name, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.serve(name, c)
	}
}

// maxLine is a line's bytes on rootd's sockets but rootd.sock, and maxGateLine on rootd.sock: a gate request
// (gate.RequestCap, 512 KiB for an ask.batch or ask.quote, #357; a Safe, live or os request past its cap, up to the
// same 512 KiB, #615) plus the provenance and Cedar outcomes agentboxd adds. floorOp checks each op's args, and the
// line's length agentboxd sends, against its gate cap again.
const (
	maxLine     = 128 << 10
	maxGateLine = 640 << 10
)

// serve reads newline-delimited JSON requests and writes one JSON reply line each. Ancillary data of any kind
// (SCM_RIGHTS included) closes the connection: rootd takes no descriptors (§2.1). So does a line over the socket's
// limit, with no reply. approve.sock takes at most maxApproveConns connections at once, and a line over 64 KiB there
// is bad_request, with its ALERT, and ends the connection (#353).
func (s *server) serve(name string, c *net.UnixConn) {
	defer c.Close()
	p, err := peerCred(c)
	if err != nil || !allowed(name, p) {
		log.Printf("%s: refused peer uid=%d groups=%v: %v", name, p.uid, p.groups, err)
		return
	}
	p.gone = func(done <-chan struct{}) bool { return hungUp(c, done) }
	limit := maxLine
	if name == sockGate {
		limit = maxGateLine
	}
	if name == sockApprove {
		if !s.approveConns.add(c, maxApproveConns) {
			return
		}
		defer s.approveConns.del(c)
		limit = wire.MaxLine
	}
	overLong := func() {
		s.approveRefused("")
		c.SetWriteDeadline(time.Now().Add(replyTimeout))
		c.Write(encode(fail("bad_request")))
	}
	var buf []byte
	b := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(64*4))
	for {
		c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		n, oobn, flags, _, err := c.ReadMsgUnix(b, oob)
		if oobn > 0 || flags&unix.MSG_CTRUNC != 0 {
			closeRights(oob[:oobn])
			log.Printf("%s: uid %d sent ancillary data: connection closed", name, p.uid)
			return
		}
		buf = append(buf, b[:max(n, 0)]...) // a failed recvmsg gives -1: a peer gone with a reply unread (ECONNRESET), a close
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if i > limit { // a line that came whole in one read is held to the limit too (#357)
				if name == sockApprove {
					overLong()
				}
				return
			}
			if r, ok := streamRequest(buf[:i]); ok && name == sockAdmin {
				rep := s.closed(name, r)
				switch {
				case s.stopping.Load():
					c.Write(encode(stopped(name, r)))
				case rep != nil:
					c.Write(encode(rep))
				case r.Op == "audit.export":
					s.export(c)
				case r.Op == "taint.review":
					s.review(c, p, r, buf[i+1:])
				case r.Op == export.Op:
					s.exportBox(c, p, r)
				case r.Op == opImport:
					s.importBox(c, p, r, buf[i+1:])
				case r.Op == opRepoImport:
					s.importRepo(c, p, r, buf[i+1:])
				case r.Op == opRepoExport:
					s.exportRepo(c, p, r)
				case r.Op == opPut:
					s.putFiles(c, p, r, buf[i+1:])
				case r.Op == opGet:
					s.getFiles(c, p, r)
				default:
					s.attach(c, r, buf[i+1:])
				}
				return
			}
			if s.answer(c, name, p, buf[:i]) != nil {
				return
			}
			buf = buf[i+1:]
		}
		if len(buf) > limit && name == sockApprove {
			overLong()
			return
		}
		if len(buf) > limit || err != nil {
			return
		}
	}
}

func closeRights(oob []byte) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for _, m := range msgs {
		if fds, err := unix.ParseUnixRights(&m); err == nil {
			for _, fd := range fds {
				syscall.Close(fd)
			}
		}
	}
}
