package rootd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/export"
	"agentbox/internal/recovery"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/sshsig"
)

// exportKey is one recovery key for all tests: to make one takes a second or more.
var exportKey = sync.OnceValue(func() (k struct{ pub, priv, sum string }) {
	dir, err := os.MkdirTemp("", "key")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	priv, pub, sum, err := recovery.GenerateKey(dir, "")
	if err != nil {
		panic(err)
	}
	a, _ := os.ReadFile(pub)
	b, _ := os.ReadFile(priv)
	k.pub, k.priv, k.sum = string(a), string(b), sum
	return k
})

// homes has a workspace for each agent of exportRig, below the root it names.
type homes string

func (h homes) Lookup(name string) (Account, error) {
	n, ok := map[string]uint32{"claude": 1, "codex": 3}[name]
	if !ok {
		return Account{}, accounts.ErrNotFound
	}
	return Account{Name: name, UID: accounts.UIDBase + n, Workspace: attach.AgentPaths(string(h), name, "").Workspace, Snaps: filepath.Join(string(h), "snaps", name)}, nil
}

// exportRig is an undoRig's box with the agents claude and codex, gone between them, a task that runs, and the audit log of the box
// that its data came from.
type exportRig struct {
	*undoRig
	root, log string // the box's root, and its audit log
	copies    groupedBtrfs
}

// groupedBtrfs notes the qgroup of each snapshot, and whether it is read-only.
type groupedBtrfs struct {
	*copyBtrfs
	got map[string]string
}

func (g groupedBtrfs) Snapshot(src, dst, q string, ro bool) error {
	g.got[filepath.Base(dst)] = fmt.Sprintf("%q %v", q, ro)
	return g.copyBtrfs.Snapshot(src, dst, q, ro)
}

func newExportRig(t *testing.T) *exportRig {
	t.Helper()
	r := &exportRig{undoRig: newUndoRig(t)}
	r.root, r.log = r.s.cfg.AttachRoot, r.gitRig.dir
	r.s.cfg.AuditDir, r.s.tasks.cfg.Accounts = r.log, homes(r.root)
	at := time.UnixMilli(1_700_000_000_000)
	_, err := accounts.Add(r.s.db, "gone", 0, at)
	must(t, err)
	_, err = accounts.Retire(r.s.db, "gone", at.Add(time.Hour), nil)
	must(t, err)
	_, err = accounts.Add(r.s.db, "codex", 5<<30, at.Add(2*time.Hour))
	must(t, err)
	_, err = r.s.db.Exec(`INSERT INTO remotes(id, project, owner, remote_url, gh_node_id, visibility) VALUES ('left', 'old', 'gone', 'https://github.com/acme/old', 'R_2', 'private')`)
	must(t, err)
	r.startTask(t)
	r.copies = groupedBtrfs{r.fb, map[string]string{}}
	r.s.tasks.cfg.Btrfs = r.copies
	for p, text := range map[string]string{"data/workspaces/claude/src/a.txt": "claude's\n", "data/workspaces/codex/b.txt": "codex's\n",
		"git/claude/app.git/HEAD": "ref: refs/heads/main\n", "state/state.db": "tasks", "memory/memory.db": "facts"} {
		r.write(t, p, text)
	}
	r.prior(t, 1, "task:older")
	lower(t, &exportLook, 5*time.Millisecond)
	return r
}

// prior makes the audit log of the i-th box before this one, with a record that names holder.
func (r *exportRig) prior(t *testing.T, i int, holder string) {
	t.Helper()
	dir := filepath.Join(r.log, "prior", strconv.Itoa(i))
	must(t, os.MkdirAll(dir, 0o700))
	a := &audit.Server{Dir: dir, Seal: plainSeal{dir}, ReserveBytes: 1 << 20, Logf: t.Logf}
	must(t, a.Start())
	if rep := a.Handle("rootd", 0, 1, []byte(`{"type":"WRITER_DEL","holder":"`+holder+`"}`)); !rep.OK {
		t.Fatal(rep)
	}
	a.Close()
}

func (r *exportRig) write(t *testing.T, rel, text string) {
	t.Helper()
	p := filepath.Join(r.root, rel)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), 0o644))
}

// start sends a box.export to exportKey.
func (r *exportRig) start(t *testing.T) *reviewer { return r.startTo(t, exportKey().pub) }

func (r *exportRig) startTo(t *testing.T, key string) *reviewer {
	t.Helper()
	return keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.exportBox(c, p, request{Op: export.Op, Key: key}) })
}

// stopAll ends the open calls as a stop of rootd does, but it doesn't wait for them.
func (r *exportRig) stopAll() {
	r.s.reviews.mu.Lock()
	defer r.s.reviews.mu.Unlock()
	for v := range r.s.reviews.open {
		v.end(errStopping)
	}
}

// stopsAt is a connection on which rootd has to stop in the middle of a message: right before at.
type stopsAt struct {
	net.Conn
	at   string
	stop func()
}

func (c stopsAt) Write(b []byte) (int, error) {
	i := bytes.Index(b, []byte(c.at))
	if i < 0 {
		return c.Conn.Write(b)
	}
	n, err := c.Conn.Write(b[:i])
	c.stop()
	if err == nil {
		i, err = c.Conn.Write(b[n:])
		n += i
	}
	return n, err
}

// waits is an export up to its pending row, with the lines that came before that.
func (r *exportRig) waits(t *testing.T) (v *reviewer, id string, lines []string) {
	t.Helper()
	v = r.start(t)
	id, lines = v.row()
	return v, id, lines
}

// row reads up to the pending row.
func (v *reviewer) row() (id string, lines []string) {
	v.t.Helper()
	for {
		m := v.next()
		if strings.Contains(m.raw, `"pending"`) {
			return pendingID(v.t, m.raw), lines
		}
		if !strings.Contains(m.raw, `"ok":true`) {
			v.t.Fatalf("the export: %s, after %q", m.raw, lines)
		}
		lines = append(lines, m.raw)
	}
}

// goes approves row id, and waits until rootd says that the file comes. ran gets how the row ended.
func (r *exportRig) goes(t *testing.T, v *reviewer, id string) (ran chan reply) {
	t.Helper()
	ran = make(chan reply, 1)
	go func() { ran <- r.approve(t, id) }()
	if m := v.next(); m.raw != `{"ok":true,"stream":true}` {
		t.Fatalf("after the approval: %s", m.raw)
	}
	return ran
}

// file is the file from the frames, and the message after them.
func (v *reviewer) file() (b []byte, last string) {
	v.t.Helper()
	for {
		var n [4]byte
		if _, err := io.ReadFull(v.in, n[:]); err != nil {
			v.t.Fatalf("no whole frame after %d bytes: %v", len(b), err)
		}
		k := int(binary.BigEndian.Uint32(n[:]))
		if k == 0 {
			return b, v.last()
		}
		b = append(b, make([]byte, k)...)
		if _, err := io.ReadFull(v.in, b[len(b)-k:]); err != nil {
			v.t.Fatalf("a frame of %d bytes after %d: %v", k, len(b)-k, err)
		}
	}
}

// left is what exports have left behind, and the state of row id.
func (r *exportRig) left(t *testing.T, id string) string {
	t.Helper()
	n := 0
	es, err := os.ReadDir(filepath.Join(r.root, ".export"))
	if err == nil {
		n = 1 + len(es)
	}
	r.s.reviews.mu.Lock()
	defer r.s.reviews.mu.Unlock()
	state, reason := r.state(id)
	return fmt.Sprintf("%d dirs, %d calls, runs %v, %s %s", n, len(r.s.reviews.open), r.s.exporting.Load() != nil, state, reason)
}

const noneLeft = "0 dirs, 0 calls, runs false, "

// filesIn are the files of a copyBtrfs's send.
func filesIn(t *testing.T, b []byte) map[string]string {
	t.Helper()
	got := map[string]string{}
	for tr := tar.NewReader(bytes.NewReader(b)); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return got
		}
		must(t, err)
		if data, _ := io.ReadAll(tr); h.Typeflag == tar.TypeReg {
			got[h.Name] = string(data)
		}
	}
}

// #117: an export says when agentboxd couldn't end the bindings of facts whose epoch is over, since the file then has them as they were.
func TestExportOldNotes(t *testing.T) {
	r := newExportRig(t)
	for _, c := range []struct {
		rep reply
		err error
		old string
	}{
		{reply{"ok": true, "facts": []any{}, "more": false}, nil, ""},
		{reply{"ok": true, "facts": []any{}, "more": false, "left": true}, nil, `"oldNotes":true,`},
		{reply{"ok": false, "reason": "gate_unavailable", "error": "agentboxd doesn't answer; try again"}, nil, `"oldNotes":true,`},
		{nil, errors.New("connect: connection refused"), `"oldNotes":true,`},
	} {
		r.s.tasks.cfg.Svc = func(string, map[string]any) (map[string]any, error) { return maps.Clone(c.rep), c.err }
		v := r.start(t)
		if got, want := v.next().raw, fmt.Sprintf(`{"copied":%d,"ok":true,%s"tasks":1}`, r.clk.at(), c.old); got != want {
			t.Errorf("agentboxd says %v, %v: the export begins with\n%s\nwant\n%s", c.rep, c.err, got, want)
		}
		v.hangUp()
	}
}

// #117: an export holds each agent's workspace, git/, state/ and memory/ as they were when it began, the audit log as it was before the
// row, and the logs of the boxes before this one. Only the key that the approver saw opens it, and in front stands what they signed, over
// the hash of the manifest, which lists every byte. Nothing goes out before the approval, and nothing stays behind.
func TestExport(t *testing.T) {
	lower(t, &exportFrame, 30_000)
	r := newExportRig(t)
	r.prior(t, 2, "task:oldest")
	r.write(t, "data/workspaces/claude/big", strings.Repeat("0123456789", 2000))
	asked := ""
	r.s.tasks.cfg.Svc = func(svc string, m map[string]any) (map[string]any, error) {
		asked += fmt.Sprintf("%s: %v, after %d copies\n", svc, m["call"], r.fb.count("snapshot "))
		return nil, errors.New("agentboxd is down")
	}
	r.s.agentOpMu.Lock() // while an agent is added or removed, no copy is taken
	early := make(chan int, 1)
	go func() {
		for r.s.exporting.Load() == nil {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		early <- r.fb.count("snapshot ")
		r.s.agentOpMu.Unlock()
	}()
	v, id, lines := r.waits(t)
	if n := <-early; n != 0 {
		t.Errorf("%d copies while an agent was added", n)
	}
	// which ends the facts of epochs that are over, for the copy. An export needs no agentboxd
	if want := "gate: memory.list, after 0 copies\n"; asked != want {
		t.Errorf("rootd asks the services\n%swant\n%s", asked, want)
	}
	// each stays in the group of what it is a copy of, or btrfs has to count everything again, and agents stand still meanwhile
	if want := map[string]string{"workspace-claude": `"1/1" true`, "workspace-codex": `"1/3" true`, "git": `"2/0" true`, "state": `"" true`, "memory": `"" true`}; !maps.Equal(r.copies.got, want) {
		t.Errorf("the copies' groups: %v", r.copies.got)
	}

	size := regexp.MustCompile(`"bytes":\d+`)
	var names []string
	for _, l := range lines {
		names = append(names, size.ReplaceAllString(l, `"bytes":N`))
	}
	want := []string{fmt.Sprintf(`{"copied":%d,"ok":true,"oldNotes":true,"tasks":1}`, r.clk.at())}
	for _, p := range []string{"workspace/claude", "workspace/codex", "git", "state", "memory", "audit/0", "audit/1", "audit/2"} {
		want = append(want, `{"bytes":N,"ok":true,"part":"`+p+`"}`)
	}
	if !slices.Equal(names, want) {
		t.Errorf("the lines before the row:\n%s\nwant\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
	var bound struct {
		Manifest, RecoveryPub string
		Agents, Bytes         int64
	}
	var raw, h string
	must(t, r.s.db.QueryRow(`SELECT bound, h FROM pending WHERE id=?`, id).Scan(&raw, &h), json.Unmarshal([]byte(raw), &bound))

	// what happens now isn't in the file
	r.write(t, "data/workspaces/claude/src/a.txt", "later\n")
	r.write(t, "state/state.db", "later")
	must(t, r.s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:later"}))
	v.c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if b, err := v.in.ReadByte(); err == nil {
		t.Fatalf("rootd sent %q before the approval", b)
	}
	v.c.SetReadDeadline(time.Time{})

	ran := r.goes(t, v, id)
	file, last := v.file()
	if rep := <-ran; rep["state"] != "executed" || last != `{"ok":true}` {
		t.Fatalf("the row: %v, and rootd's last line %s", rep, last)
	}
	if got := r.left(t, id); got != noneLeft+"executed " {
		t.Errorf("after it: %s", got)
	}
	if in, res := r.body("INTENT", id), r.body("RESULT", id); in["origin"] != "admin" || in["h"] != h || res["status"] != "executed" {
		t.Errorf("the audit log: INTENT %v, RESULT %v", in, res)
	}
	k := exportKey()
	if bytes.Contains(file, []byte("0123456789")) || bytes.Contains(file, []byte("claude")) {
		t.Error("the file has plain text")
	}

	in, err := export.Open(bytes.NewReader(file), []byte(k.priv))
	must(t, err)
	head, err := export.ReadHead(in)
	must(t, err)
	msg, _ := approval.Message(approval.HashHex(head.P))
	if _, err := sshsig.Verify(string(head.Sig), approval.Namespace, msg, []ssh.PublicKey{r.key.PublicKey()}); err != nil || approval.HashHex(head.P) != h {
		t.Errorf("the signature: %v, over %s, want %s", err, approval.HashHex(head.P), h)
	}
	p, err := approval.ParseP(head.P)
	must(t, err)
	if p.Name != export.Op || p.Bound["manifest"] != head.Digest() || head.Digest() != bound.Manifest || bound.RecoveryPub != k.sum {
		t.Errorf("P is %s and binds %v; the manifest's hash is %s, the key's %s", p.Name, p.Bound, head.Digest(), k.sum)
	}
	m, err := export.Parse(head.Manifest)
	must(t, err)
	var made int64
	must(t, r.s.db.QueryRow(`SELECT created_at FROM ids WHERE kind='agent' AND n=1`).Scan(&made))
	const at = 1_700_000_000_000
	if want := []export.Agent{{N: 1, Name: "claude", Active: true, CreatedAt: made}, {N: 2, Name: "gone", CreatedAt: at, RetiredAt: at + 3_600_000},
		{N: 3, Name: "codex", Active: true, CreatedAt: at + 7_200_000, Disk: 5 << 30}}; !reflect.DeepEqual(m.Agents, want) {
		t.Errorf("agents %+v\nwant %+v", m.Agents, want)
	}
	if want := []export.Remote{{ID: "origin", Project: "app", Agent: "claude", URL: "https://github.com/acme/app", NodeID: "R_1", Visibility: "private"}}; !reflect.DeepEqual(m.Remotes, want) {
		t.Errorf("remotes %+v", m.Remotes)
	}
	if m.Release != "0.6.0" || m.At != r.clk.at() || bound.Agents != 2 || bound.Bytes != m.Bytes() || len(m.Audit) != 3 {
		t.Errorf("the manifest: release %s, at %d, %d chains; the row binds %+v, and the parts have %d bytes", m.Release, m.At, len(m.Audit), bound, m.Bytes())
	}
	files, chains := map[string]map[string]string{}, []string{t.TempDir(), t.TempDir(), t.TempDir()}
	for _, part := range m.Parts {
		var b bytes.Buffer
		must(t, part.Copy(&b, in))
		var chain, seg int
		if n, _ := fmt.Sscanf(part.Name, "audit/%d/%d", &chain, &seg); n == 2 {
			must(t, os.WriteFile(filepath.Join(chains[chain], audit.SegName(uint64(seg))), b.Bytes(), 0o600))
		} else {
			files[part.Name] = filesIn(t, b.Bytes())
		}
	}
	if n, err := in.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("after the last part: %d bytes, %v", n, err)
	}
	if want := map[string]map[string]string{"workspace/claude": {"src/a.txt": "claude's\n", "big": strings.Repeat("0123456789", 2000)}, "workspace/codex": {"b.txt": "codex's\n"},
		"git": {"claude/app.git/HEAD": "ref: refs/heads/main\n"}, "state": {"state.db": "tasks"}, "memory": {"memory.db": "facts"}}; !reflect.DeepEqual(files, want) {
		t.Errorf("the copies hold %q", files)
	}
	for i, dir := range chains {
		var text strings.Builder
		var end string
		if _, err := audit.WalkDir(dir, func(_ uint64, rec audit.Record, hash string) { fmt.Fprintln(&text, string(rec.Body)); end = hash }); err != nil || end != m.Audit[i].Hash {
			t.Errorf("audit log %d: %v, and it ends with %s, want %s", i, err, end, m.Audit[i].Hash)
		}
		if want := []string{"task:none", "task:older", "task:oldest"}[i]; !strings.Contains(text.String(), want) || strings.Contains(text.String(), "task:later") || strings.Contains(text.String(), id) {
			t.Errorf("audit log %d lacks %s, or has later records:\n%s", i, want, text.String())
		}
	}
	if _, err := os.Stat(filepath.Join(r.root, "data/workspaces/claude/src/a.txt")); err != nil {
		t.Errorf("the box's own workspace: %v", err)
	}

	// once its client has the last line, the copies are gone and the next export can begin
	r.fb.before = func(call string) {
		if strings.HasPrefix(call, "delete ") {
			time.Sleep(20 * time.Millisecond)
		}
	}
	v, id, _ = r.waits(t)
	ran = r.goes(t, v, id)
	v.file()
	next, _, _ := r.waits(t)
	next.hangUp()
	<-ran
}

// #117: whatever ends an export before the approval, the client hears why, the row can't be approved any more, and the copies go.
func TestExportRefusals(t *testing.T) {
	r := newExportRig(t)
	exportKey()
	ended := func(name, got, want, id, state string) {
		t.Helper()
		if left := r.left(t, id); got != want || left != noneLeft+state {
			t.Errorf("%s: %s\nwant %s\nleft %s, want %s", name, got, want, left, noneLeft+state)
		}
	}
	// a box that can't make one
	broken := func(name, want string, br func(), mend func()) {
		t.Helper()
		br()
		defer mend()
		v := r.start(t)
		m := v.next()
		for strings.Contains(m.raw, `"ok":true`) {
			m = v.next()
		}
		<-v.ended
		ended(name, m.raw, want, "", " ")
	}
	v := r.startTo(t, "none")
	ended("no key", v.last(), refusal("bad_key", `recovery public key: expected a PEM "PUBLIC KEY" block`), "", " ")
	broken("the quota fence", refusal("quota_fence", ""), func() { r.s.tasks.fenced = func() bool { return true } }, func() { r.s.tasks.fenced = nil })
	sql := func(qs ...string) func() {
		return func() {
			for _, q := range qs {
				_, err := r.s.db.Exec(q)
				must(t, err)
			}
		}
	}
	broken("no agents", refusal("no_agents", "this box never had an agent, so there is nothing to export"),
		sql(`ALTER TABLE ids RENAME TO was`, `CREATE TABLE ids AS SELECT * FROM was WHERE 0`), sql(`DROP TABLE ids`, `ALTER TABLE was RENAME TO ids`))
	nested := r.s.tasks.nested
	broken("a nested subvolume", refusal("nested_subvolume", `claude: NESTED_SUBVOLUME: the workspace holds nested subvolumes ["x"]; remove them by hand first`),
		func() { r.s.tasks.nested = func(string) ([]string, error) { return []string{"x"}, nil } }, func() { r.s.tasks.nested = nested })
	for call, what := range map[string]string{"snapshot git ": "the copy of git: ", "send workspace-codex": ""} {
		broken("btrfs fails at "+call, `{"error":"`+what+`no room","ok":false}`, func() {
			r.fb.fail = func(c string) error {
				if strings.HasPrefix(c, call) {
					return errors.New("no room")
				}
				return nil
			}
		}, func() { r.fb.fail = nil })
	}
	prior := filepath.Join(r.log, "prior/1", audit.SegName(1))
	was, err := os.ReadFile(prior)
	must(t, err)
	broken("a changed audit log", `{"error":"the audit log in `+filepath.Dir(prior)+`: seg-000001.jsonl: no record starts the chain, at seq 1 after prev all zeros","ok":false}`,
		func() {
			must(t, os.WriteFile(prior, bytes.Replace(was, []byte(`"seq":1,`), []byte(`"seq":2,`), 1), 0o600))
		},
		func() { must(t, os.WriteFile(prior, was, 0o600)) })

	v, id, _ := r.waits(t)
	if got := r.start(t).last(); got != refusal("busy", "another export or an import runs") {
		t.Errorf("a second export: %s", got)
	}
	if got := r.left(t, id); got != "6 dirs, 1 calls, runs true, pending " {
		t.Errorf("while it waits: %s", got)
	}
	v.hangUp()
	ended("a client that goes", "", "", id, "denied ASK_DENIED")
	if rep := r.approveOnly(t, r.key, id); rep["ok"] == true {
		t.Errorf("the approval of an export whose client is gone: %v", rep)
	}

	// the client goes, or rootd stops, before the row: in the middle of a copy, of a read, and while an agent is removed, which can take
	// minutes. Nothing more is copied then
	stop := strings.TrimSpace(string(encode(cutOff)))
	for at, snaps := range map[string]int{"snapshot git git ro=true": 3, "send workspace-codex": 5, "send memory": 5, "": 0} {
		for _, stops := range []bool{true, false} {
			was, want := r.fb.count("snapshot "), "closed"
			var v *reviewer
			begun := make(chan struct{})
			ends := func() {
				if stops {
					want = stop
					r.stopAll()
					return
				}
				<-begun
				x := r.s.exporting.Load() // nil once the export has ended, which can be right after the client goes
				close(v.gone)
				<-x.ctx.Done()
			}
			r.fb.before = func(call string) {
				if call == at {
					ends()
				}
			}
			if at == "" {
				r.s.agentOpMu.Lock()
			}
			v = r.start(t)
			close(begun)
			if at == "" {
				waitFor(t, func() bool { return r.s.exporting.Load() != nil })
				ends()
			}
			m := v.next()
			for strings.Contains(m.raw, `"ok":true`) {
				m = v.next()
			}
			<-v.ended
			if at == "" {
				r.s.agentOpMu.Unlock()
			}
			r.fb.before = nil
			ended(fmt.Sprintf("at %q, a stop %v", at, stops), m.raw, want, "", " ")
			if n := r.fb.count("snapshot ") - was; n != snaps {
				t.Errorf("at %q, a stop %v: %d snapshots, want %d", at, stops, n, snaps)
			}
		}
	}

	// copies that stay, since btrfs fails, go with the next export, which needs that
	v, id, _ = r.waits(t)
	r.fb.fail = func(c string) error {
		if c == "delete git" {
			return errors.New("no room")
		}
		return nil
	}
	v.hangUp()
	if got := r.left(t, id); got != "2 dirs, 0 calls, runs false, denied ASK_DENIED" {
		t.Errorf("with a delete that fails: %s", got)
	}
	if got := r.start(t).last(); got != `{"error":"no room","ok":false}` {
		t.Errorf("the next one, while it still fails: %s", got)
	}
	r.fb.fail = nil
	v, id, _ = r.waits(t)
	ack := r.s.audit
	r.s.audit = func(map[string]any) error { return errors.New("auditd is down") } // and then the row can't be approved either
	v.hangUp()
	r.s.audit = ack
	ended("a client that goes while auditd is down", "", "", id, "denied ASK_DENIED")

	no := func(id, state, word string) string {
		return refusal(word, "the approval "+id+" is "+state+", so there is no file")
	}
	v, id, _ = r.waits(t)
	if rep := r.s.pendingDeny(request{ID: id}, "boxadmin"); rep["ok"] != true {
		t.Fatal(rep)
	}
	ended("a denial", v.last(), no(id, "denied", "ASK_DENIED"), id, "denied ASK_DENIED")

	v, id, _ = r.waits(t)
	r.clk.add((16 * time.Minute).Milliseconds())
	r.s.expireAll()
	ended("no answer in time", v.last(), no(id, "expired", "ASK_EXPIRED"), id, "expired ASK_EXPIRED")

	v, id, _ = r.waits(t)
	old := r.s.policy.Load()
	r.s.policy.Store(mustLoad(t, `@id("x") forbid(principal, action == Agentbox::Action::"repo.push", resource);`))
	r.approve(t, id)
	r.s.policy.Store(old)
	ended("another policy", v.last(), no(id, "refused", "STALE:policy_changed"), id, "refused STALE:policy_changed")

	// a rootd that ended left the row, and another one starts, or even runs an export of its own
	v, id, _ = r.waits(t)
	r.s.exporting.Store(nil)
	two, next, _ := r.waits(t)
	if rep := r.approve(t, id); rep["reason"] != "export_ended" {
		t.Errorf("the approval of an earlier rootd's export: %v", rep)
	}
	if got := fmt.Sprint(r.s.pendingGet(id)["error"]); got != errNoExport.Error() {
		t.Errorf("pending get says %q", got)
	}
	if state, _ := r.state(next); state != "pending" {
		t.Errorf("then the other export is %s", state)
	}
	two.hangUp()
	ended("an earlier rootd's", v.last(), no(id, "refused", "export_ended"), id, "refused export_ended")
	must(t, os.MkdirAll(filepath.Join(r.root, ".export/git/x"), 0o700), r.s.dropCopies())
	ended("its copies", "", "", id, "refused export_ended")

	v, id, _ = r.waits(t)
	if !r.s.drain(10 * time.Second) {
		t.Error("the stop waited for the export")
	}
	r.s.reqs.Unlock()
	ended("a stop", v.last(), stop, id, "denied ASK_DENIED")
	ended("a rootd that stops", r.start(t).last(), strings.TrimSpace(string(encode(stopped(sockAdmin, request{Op: export.Op})))), "", " ")
	if _, rep := (exportExec{}).Bind(r.s, nil, nil); !strings.Contains(fmt.Sprint(rep), "never_available") {
		t.Errorf("an agent's own export: %v", rep)
	}
}

// #117: an export that ends after the approval leaves the client with a file that doesn't open, whole frames, and the reason. The row
// says failed, also if rootd was gone before it could, and nothing runs twice.
func TestExportFails(t *testing.T) {
	r := newExportRig(t)
	r.write(t, "data/workspaces/claude/big", strings.Repeat("0123456789", 300_000))
	const failed = "failed EFFECT_FAILED"
	ended := func(name string, file []byte, last, want, id string, ran chan reply) {
		t.Helper()
		rep := <-ran
		if left := r.left(t, id); last != want || left != noneLeft+failed || rep["state"] != "failed" || r.body("RESULT", id)["status"] != "failed" {
			t.Errorf("%s: %s\nwant %s\nleft %s, the row %v", name, last, want, left, rep)
		}
		in, err := export.Open(bytes.NewReader(file), []byte(exportKey().priv))
		if err == nil {
			_, err = io.Copy(io.Discard, in)
		}
		if err == nil {
			t.Errorf("%s: the file opens", name)
		}
	}
	other := func(rel, text string) (*reviewer, string) { // the copy isn't what the approver signed
		v, id, _ := r.waits(t)
		r.write(t, rel, text)
		return v, id
	}
	v, id := other(".export/state/state.db", "taskz")
	ran := r.goes(t, v, id)
	file, last := v.file()
	const changed = `{"error":"export: state: its bytes are not the ones that the manifest has","ok":false}`
	ended("a changed copy", file, last, changed, id, ran)
	if got := fmt.Sprint(r.s.pendingGet(id)["error"]); !strings.Contains(got, "not the ones that the manifest has") {
		t.Errorf("pending get says %q", got)
	}
	v, id = other(".export/memory/more", "facts")
	ran = r.goes(t, v, id)
	file, last = v.file()
	ended("a longer copy", file, last, strings.Replace(changed, "state", "memory", 1), id, ran)

	v, id, _ = r.waits(t)
	ran = r.goes(t, v, id)
	io.CopyN(io.Discard, v.in, 1000)
	v.hangUp()
	ended("a client that goes", nil, "", "", id, ran)

	v, id, _ = r.waits(t)
	r.fb.before = func(call string) { // in the middle of the file, and what btrfs says then isn't the reason
		if call == "send git" {
			r.stopAll()
		}
	}
	ran = r.goes(t, v, id)
	file, last = v.file()
	r.fb.before = nil
	stop := strings.TrimSpace(string(encode(cutOff)))
	ended("a stop", file, last, stop, id, ran)

	t.Run("a client that takes nothing", func(t *testing.T) {
		short(t, &reviewSend, 200*time.Millisecond)
		v, id, _ := r.waits(t)
		ran := r.goes(t, v, id)
		<-v.ended
		ended(t.Name(), nil, "", "", id, ran)
	})
	t.Run("a slow one", func(t *testing.T) { // gets all of it: each frame has that time, not the file
		short(t, &reviewSend, time.Second)
		lower(t, &exportFrame, 1<<18)
		v, id, _ := r.waits(t)
		ran := r.goes(t, v, id)
		v.in = bufio.NewReader(slowly{v.in})
		began := time.Now()
		if _, last := v.file(); last != `{"ok":true}` || time.Since(began) < reviewSend {
			t.Errorf("after %v: %s", time.Since(began), last)
		}
		if rep := <-ran; rep["state"] != "executed" {
			t.Errorf("its row: %v", rep)
		}
	})

	// a stop cuts a message, and the client gets the rest of it: the line before the file, or the one after it, and then it has a whole file
	for at, whole := range map[string]bool{`"stream"`: false, "\x00\x00\x00\x00{": true} {
		v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
			r.s.exportBox(stopsAt{c, at, r.stopAll}, p, request{Op: export.Op, Key: exportKey().pub})
		})
		id, _ := v.row()
		ran := r.goes(t, v, id)
		file, last := v.file()
		if !whole {
			ended("a stop at "+at, file, last, stop, id, ran)
			continue
		}
		in, err := export.Open(bytes.NewReader(file), []byte(exportKey().priv))
		if err == nil {
			_, err = io.Copy(io.Discard, in)
		}
		if rep := <-ran; err != nil || last != `{"ok":true}` || rep["state"] != "executed" {
			t.Errorf("a stop at the end: %v, %s, the row %v", err, last, rep)
		}
	}

	// auditd takes no RESULT: once it does again, the row ends as the export did
	ack := r.s.audit
	for _, whole := range []bool{true, false} {
		v, id, _ := r.waits(t)
		if !whole {
			r.write(t, ".export/state/state.db", "taskz")
		}
		r.s.audit = func(m map[string]any) error {
			if m["type"] == "RESULT" {
				return errors.New("auditd is down")
			}
			return ack(m)
		}
		ran := r.goes(t, v, id)
		_, last := v.file()
		<-ran
		if state, _ := r.state(id); state != "executing" {
			t.Errorf("without its RESULT: %s", state)
		}
		r.s.audit = ack
		r.s.sweep()
		state, _ := r.state(id)
		if got := fmt.Sprintf("%s %v %v", state, r.body("RESULT", id)["status"], r.s.pendingGet(id)["error"]); whole && (last != `{"ok":true}` || got != "executed executed <nil>") ||
			!whole && (last != changed || got != "failed failed export: state: its bytes are not the ones that the manifest has") {
			t.Errorf("a whole file %v, without its RESULT: the client heard %s, and the row says %s", whole, last, got)
		}
	}
	// nor an INTENT, and nobody can say whether it got that: then there is no file
	v, id, _ = r.waits(t)
	ask := r.s.auditQ
	r.s.audit = func(m map[string]any) error {
		if m["type"] != "INTENT" {
			return ack(m)
		}
		r.s.auditQ = func(map[string]any) (map[string]any, error) { return nil, errors.New("auditd is down") }
		return errors.Join(ack(m), errors.New("i/o timeout"))
	}
	r.approve(t, id)
	r.s.audit, r.s.auditQ = ack, ask
	r.s.sweep()
	if got, why := v.last(), fmt.Sprint(r.s.pendingGet(id)["error"]); got != refusal("EFFECT_FAILED", "the approval "+id+" is failed, so there is no file") || why != "the file was never finished: run agentbox export again" {
		t.Errorf("without its INTENT: %s, and the row says %s", got, why)
	}

	// rootd dies between the INTENT and the RESULT
	v, id, _ = r.waits(t)
	fired := r.crashAt("pending.intent")
	r.approveOnly(t, r.key, id)
	waitFor(t, fired)
	v.hangUp()
	r.restart()
	if got := r.left(t, id); got != noneLeft+failed || r.body("RESULT", id)["status"] != "failed" {
		t.Errorf("after a restart: %s", got)
	}

	// a row that a phone approved has no signature that the file could carry
	v, id, _ = r.waits(t)
	_, err := r.s.db.Exec(`UPDATE pending SET sig='{"kind":"passkey"}' WHERE id=?`, id)
	must(t, err)
	if err := r.s.writeExport(r.s.exporting.Load(), nil, nil, nil, nil); err == nil || err.Error() != "only a signature on the laptop approves an export" {
		t.Errorf("an export that a phone approved: %v", err)
	}
	// a stop in the moment between the approval and the file: the client still waits for a line, so no end of frames comes before it
	_, err = r.s.db.Exec(`UPDATE pending SET sig='{"kind":"ssh"}' WHERE id=?`, id)
	must(t, err)
	x := &boxExport{openReview: &openReview{c: v.c, ctx: endedCtx(), stop: func(error) {}}, id: id}
	if err := r.s.writeExport(x, nil, nil, nil, nil); err != errStopping || len(x.cut) != 0 {
		t.Errorf("an export that ends before the file: %v, and %q is still to go", err, x.cut)
	}
	// its client goes in the moment between the check of the row and its effect
	was := r.s.exporting.Load()
	x.done = make(chan struct{})
	close(x.done)
	r.s.exporting.Store(x)
	if out := (exportExec{}).Effect(r.s, id, pendingP{P: approval.P{Name: export.Op}}, nil); out.err != errNoExport || out.detail != errNoExport.Error() {
		t.Errorf("the effect of an export that has ended: %+v", out)
	}
	r.s.exporting.Store(was)
	v.hangUp()
	if n := r.fb.count("snapshot "); n != 13*5 {
		t.Errorf("%d snapshots of 13 exports", n)
	}
}

// endedCtx is a context that a stop of rootd has ended.
func endedCtx() context.Context {
	ctx, stop := context.WithCancelCause(context.Background())
	stop(errStopping)
	return ctx
}

// slowly reads 32 KiB every 15 ms.
type slowly struct{ io.Reader }

func (s slowly) Read(b []byte) (int, error) {
	time.Sleep(15 * time.Millisecond)
	return s.Reader.Read(b[:min(len(b), 32<<10)])
}
