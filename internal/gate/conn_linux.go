package gate

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/ops"

	"golang.org/x/sys/unix"
)

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	err = raw.Control(func(fd uintptr) {
		var uc *unix.Ucred
		if uc, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); serr == nil {
			uid = uc.Uid
		}
	})
	if err == nil {
		err = serr
	}
	return uid, err
}

// lines calls f for each "\n"-terminated line on c and writes its reply. Ancillary data (SCM_RIGHTS included) closes
// the connection: the gate takes no descriptors (§2.1). So does a line over limit bytes, and a line that stops partway
// for idle, each after a typed CAP_REACHED reply, body_bytes or read_timeout (#115), which a task's (t's) socket
// records (#457). A task's gate socket takes MaxAskRequest, and exchange each method's own cap (RequestCap, #357); every
// other line protocol MaxRequest. t is nil on svc-gate.sock. What f returns beside a reply runs once that one has left, or
// couldn't.
func (s *Server) lines(t *task, c *net.UnixConn, idle time.Duration, limit int, f func([]byte) ([]byte, func(sent bool))) {
	var buf []byte
	b := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(64*4))
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		n, oobn, flags, _, err := c.ReadMsgUnix(b, oob)
		n = max(n, 0) // with an error (a deadline, a revoke's close), ReadMsgUnix can return n = -1
		if oobn > 0 || flags&unix.MSG_CTRUNC != 0 {
			if msgs, perr := unix.ParseSocketControlMessage(oob[:oobn]); perr == nil {
				for _, m := range msgs {
					if fds, err := unix.ParseUnixRights(&m); err == nil {
						for _, fd := range fds {
							unix.Close(fd)
						}
					}
				}
			}
			log.Printf("gate: peer sent ancillary data: connection closed")
			return
		}
		buf = append(buf, b[:n]...)
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if i > limit {
				s.capped(t, c, "body_bytes", int64(limit))
				return
			}
			b, after := f(buf[:i])
			_, err := c.Write(append(b, '\n'))
			if after != nil {
				after(err == nil)
			}
			if err != nil {
				return
			}
			buf = buf[i+1:]
		}
		switch {
		case len(buf) > limit:
			s.capped(t, c, "body_bytes", int64(limit))
			return
		case err != nil && len(buf) > 0 && errors.Is(err, os.ErrDeadlineExceeded):
			s.capped(t, c, "read_timeout", idle.Milliseconds())
			return
		case err != nil:
			return
		}
	}
}

// fdFree is a task connection for a Conn handler: a read that brings ancillary data (SCM_RIGHTS included) closes the
// descriptors and the connection, as lines does (§2.1).
type fdFree struct {
	*net.UnixConn
	oob []byte
}

var errAncillary = errors.New("peer sent ancillary data: connection closed")

func (f *fdFree) Read(p []byte) (int, error) {
	if f.oob == nil {
		f.oob = make([]byte, unix.CmsgSpace(64*4))
	}
	n, oobn, flags, _, err := f.ReadMsgUnix(p, f.oob)
	if oobn > 0 || flags&unix.MSG_CTRUNC != 0 {
		if msgs, perr := unix.ParseSocketControlMessage(f.oob[:oobn]); perr == nil {
			for _, m := range msgs {
				if fds, err := unix.ParseUnixRights(&m); err == nil {
					for _, fd := range fds {
						unix.Close(fd)
					}
				}
			}
		}
		f.Close()
		return 0, errAncillary
	}
	return max(n, 0), err
}

// capped is the reply to a line past an admission cap: a JSON-RPC error with no id, since the request never parsed.
func (s *Server) capped(t *task, c *net.UnixConn, what string, limit int64) {
	d := s.refused(t, ops.Deny(ops.CapReached, what, ops.Slots{By: "gate", Limit: &limit}))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	c.Write(append(denied(nil, d), '\n'))
}

// MaxConns is how many connections one task's socket serves at once; a connection past it gets CAP_REACHED{connections}
// and is closed (#115). So a task can't fill agentboxd's fd table, which would fail every other task's accept and its
// dials to rootd.sock.
const MaxConns = 8

// refusing bounds the goroutines that answer connections past a cap, across every task; past it one is just closed.
var refusing = make(chan struct{}, 64)

// busy is a connection past the cap: the Busy surface or the gate's line, then a moment for the client to finish its
// request, so its write doesn't fail before it reads the answer (at most 1 s or MaxAskRequest bytes).
func (s *Server) busy(t *task, c *net.UnixConn, limit int64) {
	defer c.Close()
	if t.app != 0 {
		if t.hold(c) { // an app's revoke ends the refused ones too
			defer t.drop(c)
			s.Apps.Busy(t.app, &fdFree{UnixConn: c}, limit)
		}
		return
	}
	if s.Busy != nil {
		s.Busy(t.id, &fdFree{UnixConn: c}, limit)
		return
	}
	d := s.refused(t, ops.Deny(ops.CapReached, "connections", ops.Slots{By: "gate", Limit: &limit}))
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(denied(nil, d), '\n')); err != nil {
		return
	}
	c.CloseWrite()
	c.SetReadDeadline(time.Now().Add(time.Second))
	io.Copy(io.Discard, io.LimitReader(&fdFree{UnixConn: c}, MaxAskRequest+1))
}

func (s *Server) accept(t *task) {
	n := cmp.Or(s.Conns, MaxConns)
	slots := make(chan struct{}, n)
	for {
		c, err := broker.AcceptRetry(t.ln, t.String())
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("%s: accept: %v", t, err)
			}
			return
		}
		uc := c.(*net.UnixConn)
		if uid, err := peerUID(uc); err != nil || uid != t.uid { // only that task's agent uid, or that app's (§2.1)
			log.Printf("%s: refused peer uid %d (want %d): %v", t, uid, t.uid, err)
			uc.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.serve(t, uc)
			}()
			continue
		default:
		}
		select {
		case refusing <- struct{}{}:
			go func() { defer func() { <-refusing }(); s.busy(t, uc, int64(n)) }()
		default:
			uc.Close()
		}
	}
}

// serve is one task or app connection, past the peer check, held so revoke closes it.
func (s *Server) serve(t *task, c *net.UnixConn) {
	defer c.Close()
	if !t.hold(c) {
		return
	}
	defer t.drop(c)
	if t.app != 0 {
		s.Apps.Conn(t.app, t.agent, &fdFree{UnixConn: c})
		return
	}
	if s.Conn != nil {
		s.Conn(t.id, t.agent, t.chain, &fdFree{UnixConn: c})
		return
	}
	idle := cmp.Or(s.Idle, 10*time.Minute)
	if s.Handle != nil {
		s.lines(t, c, idle, MaxRequest, func(l []byte) ([]byte, func(bool)) { return s.Handle(t.id, l), nil })
		return
	}
	s.lines(t, c, idle, MaxAskRequest, func(l []byte) ([]byte, func(bool)) { return s.exchange(t, l) })
}

// ServeControl serves svc-gate.sock: rootd's register and revoke, uid 0 only (§2.1).
func (s *Server) ServeControl(l net.Listener) error {
	for {
		c, err := broker.AcceptRetry(l, "svc-gate.sock")
		if err != nil {
			return err
		}
		go func(c *net.UnixConn) {
			defer c.Close()
			if uid, err := peerUID(c); err != nil || uid != 0 {
				log.Printf("svc-gate.sock: refused peer uid %d: %v", uid, err)
				return
			}
			s.fromRootd(c)
		}(c.(*net.UnixConn))
	}
}

// fromRootd answers each line that rootd sends on c.
func (s *Server) fromRootd(c *net.UnixConn) {
	s.lines(nil, c, time.Minute, MaxRequest, func(l []byte) ([]byte, func(bool)) {
		b, _ := json.Marshal(s.control(l, func() bool { return hungUp(c) }))
		return b, nil
	})
}

// hungUp reports whether c's peer has closed its end, or can't be asked. poll tells it with POLLHUP, which a half-close doesn't raise.
func hungUp(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	n, perr := 0, error(unix.EINTR) // the runtime's own signals end a poll too
	err = raw.Control(func(fd uintptr) {
		for perr == unix.EINTR {
			n, perr = unix.Poll([]unix.PollFd{{Fd: int32(fd)}}, 0) // no events: poll reports POLLHUP and POLLERR all the same
		}
	})
	return err != nil || perr != nil || n > 0
}
