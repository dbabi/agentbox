package rootd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/approvald/wire"
	"agentbox/internal/audit"
	"agentbox/internal/export"
	"agentbox/internal/rootd/attach"
)

// #273: the sockets come from the units, so a missing, miscounted or unexpected one is a refusal, which systemd never
// restarts, not an error rootd would hit again at every restart.
func TestListenersRefuse(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	for _, env := range [][3]string{
		{"", "", ""},                  // not run by systemd
		{pid, "0", ""},                // no sockets
		{pid, "2", "admin"},           // a name short
		{pid, "1", "resolve-unknown"}, // a socket rootd has no use for
	} {
		t.Setenv("LISTEN_PID", env[0])
		t.Setenv("LISTEN_FDS", env[1])
		t.Setenv("LISTEN_FDNAMES", env[2])
		if _, err := listeners(); !errors.Is(err, ErrRefused) {
			t.Errorf("LISTEN_PID=%q LISTEN_FDS=%q LISTEN_FDNAMES=%q: %v", env[0], env[1], env[2], err)
		}
	}
}

// asIDs makes lookupUID and lookupGID name the users and groups in uids and gids, and no others, for the test.
func asIDs(t *testing.T, uids, gids map[string]uint32) {
	u, g := lookupUID, lookupGID
	t.Cleanup(func() { lookupUID, lookupGID = u, g })
	lookupUID = func(n string) (uint32, bool) { id, ok := uids[n]; return id, ok }
	lookupGID = func(n string) (uint32, bool) { id, ok := gids[n]; return id, ok }
}

// #353: approve.sock takes uid agentbox-approve and no other, root included; rootd-admin.sock refuses that uid at
// connect whatever its groups, agentbox-admin among them, and takes root and the group's other members. With no
// agentbox-approve user, approve.sock admits nobody.
func TestApprovePeers(t *testing.T) {
	asIDs(t, map[string]uint32{"agentbox-approve": 990, "agentbox": 991}, map[string]uint32{"agentbox-admin": 980})
	for _, c := range []struct {
		sock string
		p    peer
		ok   bool
	}{
		{sockApprove, peer{uid: 990, groups: []uint32{990}}, true},
		{sockApprove, peer{uid: 0, groups: []uint32{0}}, false},
		{sockApprove, peer{uid: 991, groups: []uint32{990}}, false},
		{sockApprove, peer{uid: 1000, groups: []uint32{980, 990}}, false},
		{sockAdmin, peer{uid: 990, groups: []uint32{990, 980}}, false},
		{sockAdmin, peer{uid: 990, groups: []uint32{980}}, false},
		{sockAdmin, peer{uid: 1000, groups: []uint32{1000, 980}}, true},
		{sockAdmin, peer{uid: 0, groups: []uint32{0}}, true},
		{sockAdmin, peer{uid: 1000, groups: []uint32{1000}}, false},
	} {
		if got := allowed(c.sock, c.p); got != c.ok {
			t.Errorf("%s, uid %d groups %v: %v", c.sock, c.p.uid, c.p.groups, got)
		}
	}
	asIDs(t, nil, map[string]uint32{"agentbox-admin": 980})
	if allowed(sockApprove, peer{uid: 990}) || !allowed(sockAdmin, peer{uid: 990, groups: []uint32{980}}) {
		t.Error("with no agentbox-approve user")
	}
}

// #353: through serve, as uid agentbox-approve: each line gets one reply line, a line of exactly 64 KiB is read as a
// line, and one of 64 KiB and 1 byte is bad_request, with its ALERT, and ends the connection; so does ancillary data,
// with no reply. More than maxApproveConns at once close at once. As agentbox-approve with agentbox-admin among its
// groups, rootd-admin.sock closes the connection without a reply.
func TestApproveServe(t *testing.T) {
	asIDs(t, map[string]uint32{"agentbox-approve": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	x := newApproveRig(t)
	conn := func(sock string) (*net.UnixConn, *bufio.Reader) {
		cli, srv := pair(t)
		go x.s.serve(sock, srv)
		return cli, bufio.NewReader(cli)
	}
	cli, rd := conn(sockApprove)
	ask := func(line string) string {
		if _, err := cli.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		l, _ := rd.ReadString('\n')
		return l
	}
	if r := ask(getLine(nil)); r != `{"ok":false,"reason":"not_found"}`+"\n" {
		t.Errorf("pending.get: %q", r)
	}
	full := getLine(nil)
	full += strings.Repeat(" ", wire.MaxLine-len(full))
	if r := ask(full); r != `{"ok":false,"reason":"not_found"}`+"\n" {
		t.Errorf("a 64 KiB line: %q", r)
	}
	if r := ask(full + " "); r != `{"ok":false,"reason":"bad_request"}`+"\n" {
		t.Errorf("a line of 64 KiB and 1 byte: %q", r)
	}
	if b, err := io.ReadAll(rd); len(b) != 0 || err != nil {
		t.Errorf("after the long line: %q, %v", b, err)
	}
	if counts, _ := x.alertCounts(1); len(counts) != 1 || counts[0] != "1 <nil>" {
		t.Errorf("the long line's ALERT: %v", counts)
	}
	// SCM_RIGHTS: the connection ends, with no reply
	cli, rd = conn(sockApprove)
	f, _ := os.Open(os.DevNull)
	defer f.Close()
	if _, _, err := cli.WriteMsgUnix([]byte(getLine(nil)+"\n"), unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(rd); len(b) != 0 {
		t.Errorf("a line with a descriptor got %q", b)
	}
	// the connection cap
	for range maxApproveConns {
		c, r := conn(sockApprove)
		c.Write([]byte(getLine(nil) + "\n"))
		r.ReadString('\n') // served, so it is counted
	}
	if _, r := conn(sockApprove); readNothing(r) != nil {
		t.Error("a connection past the cap got a reply")
	}
	// rootd-admin.sock: agentbox-approve, though in agentbox-admin, gets no reply
	cli, rd = conn(sockAdmin)
	cli.Write([]byte(`{"op":"approver.list"}` + "\n"))
	if err := readNothing(rd); err != nil {
		t.Errorf("rootd-admin.sock as agentbox-approve: %v", err)
	}
}

// readNothing reads r to its end: nil if it ends with no byte, at EOF or at the reset of a peer that closed with input
// unread.
func readNothing(r io.Reader) error {
	b, err := io.ReadAll(r)
	if len(b) > 0 {
		return errors.New("read " + strconv.Quote(string(b)))
	}
	if errors.Is(err, unix.ECONNRESET) {
		return nil
	}
	return err
}

// #353: a peer that closes with rootd's reply unread makes rootd's next read fail with ECONNRESET, which ReadMsgUnix
// returns as -1 bytes; serve ends that connection and goes on serving the others, on every socket.
func TestServePeerGone(t *testing.T) {
	asIDs(t, map[string]uint32{"agentbox-approve": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
	x := newApproveRig(t)
	for _, sock := range []string{sockApprove, sockSeal} {
		if sock == sockSeal {
			asIDs(t, map[string]uint32{"agentbox-audit": uint32(os.Getuid())}, nil)
		}
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() { x.s.serve(sock, srv); close(done) }()
		cli.Write([]byte(`{"op":"x"}` + "\n"))
		time.Sleep(100 * time.Millisecond) // the reply is written, and never read
		cli.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: serve still runs after its peer left", sock)
		}
	}
}

// #357: rootd.sock reads a line of maxGateLine bytes, 640 KiB, which holds a 512 KiB ask.batch or ask.quote request
// and what agentboxd adds, and closes the connection with no reply at one byte more; rootd-admin.sock keeps maxLine.
func TestGateLineLimit(t *testing.T) {
	g := newGitRig(t)
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	pad := func(n int) string {
		l := `{"op":"budget.left","task":"task_01M9000000000000000000000Z"}`
		return l[:len(l)-1] + strings.Repeat(" ", n-len(l)) + "}\n"
	}
	for _, c := range []struct {
		sock  string
		n     int
		reply bool
	}{{sockGate, maxGateLine, true}, {sockGate, maxGateLine + 1, false}, {sockAdmin, maxLine + 1, false}} {
		cli, srv := pair(t)
		go g.s.serve(c.sock, srv)
		go cli.Write([]byte(pad(c.n)))
		b, _ := bufio.NewReader(cli).ReadBytes('\n') // a connection closed with no reply ends with none
		if got := len(b) > 0; got != c.reply {
			t.Errorf("%s, a line of %d bytes: reply %q", c.sock, c.n, b)
		}
	}
}

// #133: on rootd-admin.sock, audit.export's connection turns into its tar, which ends with the connection; while
// rootd stops it gets the stopping reply. On rootd.sock it is bad_request, and no tar follows.
func TestAuditExportServe(t *testing.T) {
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, audit.SegName(1)), []byte("one\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	s := &server{cfg: Config{AuditDir: dir}}
	ask := func(sock string) (string, []byte) {
		cli, srv := pair(t)
		go s.serve(sock, srv)
		cli.Write([]byte(`{"op":"audit.export"}` + "\n"))
		cli.CloseWrite() // a line-at-a-time socket then ends the connection after its reply
		b, _ := io.ReadAll(cli)
		line, rest, _ := bytes.Cut(b, []byte("\n"))
		return string(line), rest
	}
	line, rest := ask(sockAdmin)
	var got []uint64
	if err := audit.ReadExport(bytes.NewReader(rest), func(n uint64, _ []byte) error { got = append(got, n); return nil }); line != `{"ok":true}` ||
		err != nil || len(got) != 1 || got[0] != 1 {
		t.Errorf("rootd-admin.sock: %s, %v, %v", line, err, got)
	}
	if line, rest := ask(sockGate); line != `{"ok":false,"reason":"bad_request"}` || len(rest) != 0 {
		t.Errorf("rootd.sock: %s, then %q", line, rest)
	}
	s.stopping.Store(true)
	if line, rest := ask(sockAdmin); !strings.Contains(line, `"reason":"stopping"`) || len(rest) != 0 {
		t.Errorf("while rootd stops: %s, then %q", line, rest)
	}
}

// #165: taint.review takes over its connection on rootd-admin.sock, where the client's answer can come in one write with the call.
// A client that goes leaves nothing: while rootd reads, while it waits for the answer, or by the end of its input alone, which
// still gets the whole page. A peer that is no admin gets no byte and has nothing read for it, and rootd.sock has no such call.
func TestReviewServe(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "notes.txt", "hello\n")
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	const call = `{"op":"taint.review","subject":"claude"}` + "\n"
	start := func(sock, lines string) *reviewer {
		cli, srv := pair(t)
		v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), ended: make(chan struct{})}
		go func() { r.s.serve(sock, srv); close(v.ended) }()
		cli.Write([]byte(lines)) // fails if rootd has closed on a peer that is no admin by then
		return v
	}
	over := func(name string, v *reviewer) {
		t.Helper()
		select {
		case <-v.ended:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: rootd still reviews", name)
		}
		if left := r.left(t); left != nothingLeft {
			t.Errorf("%s: %s", name, left)
		}
	}

	reading, release := holdRead(t)
	v := start(sockAdmin, call)
	<-reading
	r.s.reviews.mu.Lock()
	var held *openReview
	for held = range r.s.reviews.open {
	}
	r.s.reviews.mu.Unlock()
	v.c.Close()
	<-held.ctx.Done() // poll told rootd, which reads and writes nothing meanwhile
	release()
	over("gone while rootd reads", v)

	v = start(sockAdmin, call)
	if no := v.read(); no != "" || !strings.Contains(v.page, "+hello\n") {
		t.Fatalf("the review: %s\n%s", no, v.page)
	}
	v.c.Close()
	over("gone before the answer", v)

	v = start(sockAdmin, call)
	v.c.CloseWrite()
	if no := v.read(); no != "" || !strings.Contains(v.page, "+hello\n") || v.last() != "closed" {
		t.Errorf("the end of the client's input: %s\n%s", no, v.page)
	}
	over("the end of the client's input", v)

	for sock, want := range map[string]string{sockAdmin: "closed", sockGate: `{"ok":false,"reason":"bad_request"}`} {
		calls, records := r.did(func() {
			if sock == sockAdmin {
				asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
			}
			v = start(sock, call)
			v.c.CloseWrite()
			if got := v.next().raw; got != want {
				t.Errorf("%s, no admin: %s", sock, got)
			}
			over(sock, v)
		})
		asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
		if len(calls)+len(records) > 0 {
			t.Errorf("%s, no admin: %q, %q", sock, calls, records)
		}
	}

	v = start(sockAdmin, call+`{"pend":true}`+"\n")
	if no := v.read(); no != "" {
		t.Fatalf("the review: %s", no)
	}
	id := pendingID(t, v.last())
	if got := r.clears(t); len(got) != 1 || got[0] != id+" pending" {
		t.Errorf("an answer in one write with the call: %q", got)
	}
	r.s.stopping.Store(true)
	if got := start(sockAdmin, call).last(); !strings.Contains(got, `"reason":"stopping"`) {
		t.Errorf("while rootd stops: %s", got)
	}
}

// #117: box.export takes over its connection on rootd-admin.sock too: a client gets a whole file there, and one that closes while an
// approver is asked leaves nothing. A peer that is no admin gets no byte, and rootd.sock has no such call.
func TestExportServe(t *testing.T) {
	r := newExportRig(t)
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	start := func(sock string) *reviewer {
		cli, srv := pair(t)
		v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), ended: make(chan struct{})}
		go func() { r.s.serve(sock, srv); close(v.ended) }()
		cli.Write(encode(reply{"op": export.Op, "key": exportKey().pub})) // fails if rootd has closed on a peer that is no admin by then
		return v
	}
	over := func(name string, v *reviewer, id, state string) {
		t.Helper()
		select {
		case <-v.ended:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: rootd still serves it", name)
		}
		if left := r.left(t, id); left != noneLeft+state {
			t.Errorf("%s: %s", name, left)
		}
	}
	v := start(sockAdmin)
	id, _ := v.row()
	ran := r.goes(t, v, id)
	file, last := v.file()
	in, err := export.Open(bytes.NewReader(file), []byte(exportKey().priv))
	if err == nil {
		_, err = io.Copy(io.Discard, in)
	}
	if rep := <-ran; err != nil || last != `{"ok":true}` || rep["state"] != "executed" {
		t.Errorf("an export: %v, %s, the row %v", err, last, rep)
	}
	over("an export", v, id, "executed ")

	v = start(sockAdmin)
	id, _ = v.row()
	v.c.Close() // poll tells rootd, which reads and writes nothing meanwhile
	over("a client that goes", v, id, "denied ASK_DENIED")

	v = start(sockGate)
	v.c.CloseWrite() // rootd.sock takes the next request on the same connection
	if got := v.next().raw; got != `{"ok":false,"reason":"bad_request"}` {
		t.Errorf("rootd.sock: %s", got)
	}
	over("rootd.sock", v, "", " ")
	asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
	v = start(sockAdmin)
	if got := v.next().raw; got != "closed" {
		t.Errorf("no admin: %s", got)
	}
	over("no admin", v, "", " ")
}

// #974: repo.import takes over its connection on rootd-admin.sock too, where the bundle can begin in one write with the call. A client that
// goes in the middle of it leaves nothing. A peer that is no admin gets no byte, and rootd.sock has no such call.
func TestRepoImportServe(t *testing.T) {
	r := newCloneRig(t)
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	call := encode(reply{"op": opRepoImport, "agent": "claude", "repo": "website"})
	start := func(sock string, sent []byte) *reviewer {
		cli, srv := pair(t)
		v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), ended: make(chan struct{})}
		go func() { r.s.serve(sock, srv); close(v.ended) }()
		cli.Write(sent) // fails if rootd has closed on a peer that is no admin by then
		return v
	}
	var ids []string
	over := func(name string, v *reviewer) {
		t.Helper()
		select {
		case <-v.ended:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: rootd still serves it", name)
		}
		if r.rows(t) != len(ids) || !slices.Equal(r.incoming(t), ids) {
			t.Errorf("%s: %d rows, the bundles of %q, want %q", name, r.rows(t), r.incoming(t), ids)
		}
	}
	whole := slices.Concat(call, r.bundle(t, "main"))
	v := start(sockAdmin, whole)
	v.c.CloseWrite()
	ids = append(ids, pendingID(t, v.last()))
	over("an import", v)

	v = start(sockAdmin, whole[:len(whole)-50])
	if !eventually(func() bool { return len(r.incoming(t)) == 2 }) {
		t.Error("no bundle comes in")
	}
	v.c.Close()
	over("a client that goes", v)

	v = start(sockGate, call)
	v.c.CloseWrite() // rootd.sock takes the next request on the same connection
	if got := v.next().raw; got != `{"ok":false,"reason":"bad_request"}` {
		t.Errorf("rootd.sock: %s", got)
	}
	over("rootd.sock", v)
	asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
	v = start(sockAdmin, whole)
	if got := v.next().raw; got != "closed" {
		t.Errorf("no admin: %s", got)
	}
	over("no admin", v)
}

// #1127: so does repo.export. A client that goes in the middle of the file ends it.
func TestRepoExportServe(t *testing.T) {
	r := newCloneRig(t)
	r.large(t)
	r.approve(t, r.imports(t, "website"))
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	start := func(sock string) *reviewer {
		cli, srv := pair(t)
		v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), ended: make(chan struct{})}
		go func() { r.s.serve(sock, srv); close(v.ended) }()
		cli.Write(encode(reply{"op": opRepoExport, "agent": "claude", "repo": "website", "branch": "main"})) // fails if rootd has closed on a peer that is no admin by then
		return v
	}
	if first, file, last := start(sockAdmin).whole(); first != r.first(t, false) || len(file) < 4<<20 || last != `{"ok":true}` {
		t.Errorf("an export: %s, %d bytes, %s", first, len(file), last)
	}
	v := start(sockAdmin)
	v.next()
	v.c.Close()
	select {
	case <-v.ended:
	case <-time.After(20 * time.Second):
		t.Fatal("a client that goes: rootd still serves it")
	}
	v = start(sockGate)
	v.c.CloseWrite() // rootd.sock takes the next request on the same connection
	if got := v.last(); got != `{"ok":false,"reason":"bad_request"}` {
		t.Errorf("rootd.sock: %s", got)
	}
	asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
	if got := start(sockAdmin).last(); got != "closed" {
		t.Errorf("no admin: %s", got)
	}
}

// #920: one control-path check of an agent runs at a time. Whoever asked for another waits, until they hang up; a client that
// only ends its input still gets its reply.
func TestChangesWait(t *testing.T) {
	asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: homes(root), Btrfs: &copyBtrfs{}}, nested: func(string) ([]string, error) { return nil, nil }}
	s := &server{db: db, cfg: Config{AttachRoot: root}, tasks: tk, depcheck: depcheckHere(t)}
	ask := func(agent string) (*net.UnixConn, chan struct{}) {
		p := attach.AgentPaths(root, agent, "")
		if err := errors.Join(os.MkdirAll(p.Workspace, 0o755), os.MkdirAll(p.SessionHome, 0o700)); err != nil {
			t.Fatal(err)
		}
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() { s.serve(sockAdmin, srv); close(done) }()
		cli.Write([]byte(`{"op":"attach.changes","name":"` + agent + `"}` + "\n"))
		return cli, done
	}
	reply := func(cli *net.UnixConn) string {
		cli.CloseWrite()
		b, _ := io.ReadAll(cli)
		return string(b)
	}
	const none = `"changes":[]`
	unlock := s.checks.lock("claude")
	gone, ended := ask("claude")
	gone.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Error("a wait for the check goes on 10 s after its admin hung up")
	}
	cli, ended := ask("claude")
	cli.CloseWrite()
	other, _ := ask("codex")
	if rep := reply(other); !strings.Contains(rep, none) {
		t.Errorf("another agent's check: %s", rep)
	}
	select {
	case <-ended:
		t.Error("a check ran beside another of the same agent")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	if rep := reply(cli); !strings.Contains(rep, none) {
		t.Errorf("once the other ended: %s", rep)
	}
}

// TestTrialStream: a connection that an operation would keep ends with the refusal, and nothing after it (#1167).
func TestTrialStream(t *testing.T) {
	m := newOSSim(t)
	kept := m.trying(t)
	m.s.cfg.AuditDir = t.TempDir()
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	ask := func(op string) string {
		cli, srv := pair(t)
		go m.s.serve(sockAdmin, srv)
		line, _ := json.Marshal(map[string]any{"op": op})
		cli.Write(append(line, '\n'))
		cli.CloseWrite()
		b, _ := io.ReadAll(cli)
		return string(b)
	}
	for _, op := range streams {
		if got := ask(op); !strings.Contains(got, `"reason":"trial"`) || strings.Count(got, "\n") != 1 {
			t.Errorf("%s: %q", op, got)
		}
	}
	kept()
	if got := ask("audit.export"); !strings.HasPrefix(got, `{"ok":true}`+"\n") {
		t.Errorf("audit.export once the update is kept: %q", got)
	}
}
