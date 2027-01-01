package rootd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/wsfs"
)

// filesRig is a reviewRig whose admin puts files into claude's workspace, which is clean, and takes files of it.
type filesRig struct{ *reviewRig }

func newFilesRig(t *testing.T) *filesRig {
	t.Helper()
	r := &filesRig{newReviewRig(t)}
	r.clean(t)
	return r
}

func (r *filesRig) clean(t *testing.T) {
	t.Helper()
	r.ledger(t, "UPDATE taint SET tainted=0 WHERE subject=?", undoWS)
}

// inTar is one entry of an archive: a file with text by default.
type inTar struct {
	name, text string
	kind       byte
	mode       int64
	link       string
}

func archiveOf(t *testing.T, entries ...inTar) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if strings.HasSuffix(e.name, "/") {
			e.kind = tar.TypeDir
		}
		if e.kind == tar.TypeXGlobalHeader { // it can't have a size or a mode
			must(t, w.WriteHeader(&tar.Header{Typeflag: e.kind, Name: e.name, PAXRecords: map[string]string{"comment": e.text}}))
			continue
		}
		must(t, w.WriteHeader(&tar.Header{Typeflag: cmp.Or(e.kind, tar.TypeReg), Name: e.name, Linkname: e.link, Mode: cmp.Or(e.mode, 0o644), Size: int64(len(e.text))}))
		_, err := io.WriteString(w, e.text)
		must(t, err)
	}
	must(t, w.Close())
	return b.Bytes()
}

// put is agentbox workspace put of b.
func (r *filesRig) put(t *testing.T, agent string, replace bool, b []byte) *reviewer {
	t.Helper()
	first := min(100, len(b)) // came with the request
	v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.putFiles(c, p, request{Op: opPut, Agent: agent, Replace: replace}, b[:first])
	})
	go func() {
		v.c.Write(b[first:])
		v.c.CloseWrite()
	}()
	return v
}

// get is agentbox workspace get of at.
func (r *filesRig) get(t *testing.T, agent, at string) *reviewer {
	t.Helper()
	return keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.getFiles(c, p, request{Op: opGet, Agent: agent, Path: at})
	})
}

// has is what there is below dir, a line each: a folder ends with a slash, and a file has its mode and the SHA-256 of what it holds.
func has(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	must(t, filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v", rel, fi.Mode())
		if fi.Mode().IsRegular() {
			line += " " + sha(string(mustRead(t, p)))
		}
		lines = append(lines, line)
		return nil
	}))
	return strings.Join(lines, "\n")
}

// of is the body of the last record of type typ that a put or get left.
func (r *filesRig) of(typ string) map[string]any {
	all := regexp.MustCompile(`"opId":"(op_[0-9A-Z]{26})"`).FindAllStringSubmatch(r.chain(), -1)
	if len(all) == 0 {
		return nil
	}
	return r.body(typ, all[len(all)-1][1])
}

// #1138: a tar archive of files and folders becomes files of the agent. Before the agent can see one, the audit log has who put what there,
// and the workspace is tainted.
func TestWorkFilesPut(t *testing.T) {
	r := newFilesRig(t)
	me, err := user.Current()
	must(t, err)
	r.undoRig.put(t, "old/note.txt", "mine")
	pdf := make([]byte, 300<<10)
	rand.Read(pdf)
	b := archiveOf(t, inTar{name: "pax_global_header", kind: tar.TypeXGlobalHeader, text: strings.Repeat("0f", 20)}, // git archive begins with one
		inTar{name: "./"}, inTar{name: "./._report.pdf", text: "macOS"}, inTar{name: "./report.pdf", text: string(pdf), mode: 0o600},
		inTar{name: "data/", mode: 0o700}, inTar{name: "data/b.csv", text: "3,4\n"}, inTar{name: "data/a.csv", text: "1,2\n"}, inTar{name: "tools/bin/run.sh", text: "#!/bin/sh\n", mode: 0o744},
		inTar{name: "old/new.txt"}, inTar{name: "empty/"},
		inTar{name: "data/c.csv", kind: tar.TypeLink, link: "./data/b.csv", mode: 0o755})
	sums := ""
	for _, f := range [][2]string{{"data/a.csv", "1,2\n"}, {"data/b.csv", "3,4\n"}, {"data/c.csv", "3,4\n"}, {"old/new.txt", ""}, {"report.pdf", string(pdf)}, {"tools/bin/run.sh", "#!/bin/sh\n"}} {
		sums += sha(f[1]) + "  " + f[0] + "\n"
	}
	ack, seen := r.s.audit, []string{}
	r.s.audit = func(m map[string]any) error {
		seen = append(seen, fmt.Sprint(m["type"], " ", strings.Count(has(t, r.ws), "\n")+1))
		if r.s.agentMu.TryLock() {
			r.s.agentMu.Unlock()
			t.Errorf("at its %v the agent can be removed", m["type"])
		}
		return ack(m)
	}
	var last string
	calls, records := r.did(func() { last = r.put(t, "claude", false, b).last() })
	r.s.audit = ack
	const paths = `"/workspace/data","/workspace/empty","/workspace/old/new.txt","/workspace/report.pdf","/workspace/tools/bin/run.sh"`
	if want := fmt.Sprintf(`{"bytes":%d,"files":6,"left":1,"more":0,"ok":true,"paths":[%s],"wasClean":true}`, len(pdf)+22, paths); last != want {
		t.Errorf("the answer: %s\nwant %s", last, want)
	}
	want := strings.Join([]string{"data drwxr-xr-x", "data/a.csv -rw-r--r-- " + sha("1,2\n"), "data/b.csv -rw-r--r-- " + sha("3,4\n"), "data/c.csv -rwxr-xr-x " + sha("3,4\n"), "empty drwxr-xr-x", "old drwxr-xr-x",
		"old/new.txt -rw-r--r-- " + sha(""), "old/note.txt -rw-r--r-- " + sha("mine"), "report.pdf -rw-r--r-- " + sha(string(pdf)), "tools drwxr-xr-x", "tools/bin drwxr-xr-x",
		"tools/bin/run.sh -rwxr-xr-x " + sha("#!/bin/sh\n")}, "\n")
	if got := has(t, r.ws); got != want {
		t.Errorf("the workspace has\n%s\nwant\n%s", got, want)
	}
	if want := []string{"INTENT workspace.put admin", "TAINT " + undoWS + " workspace.put", "RESULT executed"}; !slices.Equal(records, want) {
		t.Errorf("the audit has %q, want %q", records, want)
	}
	if want := []string{"INTENT 2", "TAINT 2", "RESULT 12"}; !slices.Equal(seen, want) { // old and its note were there
		t.Errorf("at each record the workspace has: %q, want %q", seen, want)
	}
	if want := []string{"sync claude", "sync claude"}; !slices.Equal(calls, want) { // the files before their names, and then the names
		t.Errorf("btrfs ran %q, want %q", calls, want)
	}
	if b := r.of("INTENT"); b["agent"] != "claude" || jsonOf(b["chain"]) != jsonOf([]string{"human:" + me.Username}) || jsonOf(b["args"]) != fmt.Sprintf(
		`{"agent":"claude","bytes":%d,"files":6,"names":["data","empty","old/new.txt","report.pdf","tools/bin/run.sh"],"replace":false,"sha256":"%s"}`, len(pdf)+22, sha(sums)) {
		t.Errorf("its INTENT: %v", b)
	}

	// the same once more: each name is taken, until --replace
	_, records = r.did(func() { last = r.put(t, "claude", false, b).last() })
	if want := refusal("taken", "/workspace/report.pdf is there already, so nothing was put. With --replace the new file takes its place"); last != want || len(records) > 0 {
		t.Errorf("once more: %s\nwant %s\nand the audit has %q", last, want, records)
	}
	b = archiveOf(t, inTar{name: "report.pdf", text: "newer"})
	if last, want := r.put(t, "claude", true, b).last(), `{"bytes":5,"files":1,"left":0,"more":0,"ok":true,"paths":["/workspace/report.pdf"],"wasClean":false}`; last != want {
		t.Errorf("with --replace: %s\nwant %s", last, want)
	}
	if got := has(t, r.ws); got != strings.Replace(want, sha(string(pdf)), sha("newer"), 1) {
		t.Errorf("after --replace the workspace has\n%s", got)
	}
	if b := r.of("INTENT"); jsonOf(b["args"]) != `{"agent":"claude","bytes":5,"files":1,"names":["report.pdf"],"replace":true,"sha256":"`+sha(sha("newer")+"  report.pdf\n")+`"}` {
		t.Errorf("its INTENT: %v", b)
	}
}

// A laptop's tar sends a folder that has a link beside its own file with h. Each name then is a file of its own.
func TestWorkFilesLinkBesideItsFile(t *testing.T) {
	r := newFilesRig(t)
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, "project", name) }
	must(t, os.Mkdir(at(""), 0o755), os.WriteFile(at("AGENTS.md"), []byte("rules\n"), 0o644), os.Symlink("AGENTS.md", at("CLAUDE.md")), os.Link(at("AGENTS.md"), at("NOTES.md")))
	send := func(how string) string {
		b, err := exec.Command("tar", how, "-", "-C", dir, "project").Output()
		must(t, err)
		return r.put(t, "claude", false, b).last()
	}
	if got, want := send("cf"), "project/CLAUDE.md is a link, and the box takes only files and folders. With tar chf - in place of tar cf - your laptop sends what it leads to."; !strings.Contains(got, want) {
		t.Errorf("without h: %s\nwant %s", got, want)
	}
	if got, want := send("chf"), `{"bytes":18,"files":3,"left":0,"more":0,"ok":true,"paths":["/workspace/project"],"wasClean":true}`; got != want {
		t.Errorf("with h: %s\nwant %s", got, want)
	}
	rules := " -rw-r--r-- " + sha("rules\n")
	if got, want := has(t, r.ws), "project drwxr-xr-x\nproject/AGENTS.md"+rules+"\nproject/CLAUDE.md"+rules+"\nproject/NOTES.md"+rules; got != want {
		t.Errorf("the workspace has\n%s\nwant\n%s", got, want)
	}
	must(t, os.WriteFile(filepath.Join(r.ws, "project/CLAUDE.md"), []byte("other rules\n"), 0o644))
	if got := string(mustRead(t, filepath.Join(r.ws, "project/AGENTS.md"))); got != "rules\n" {
		t.Errorf("a change of one name changes another: %q", got)
	}
}

// A clear that a person has signed goes through beside a put: the put doesn't wait long for the workspace, and can be run again.
func TestWorkFilesPutGivesWay(t *testing.T) {
	r := newClearRig(t)
	f := &filesRig{r.reviewRig}
	id, _ := r.waits(t)
	lower(t, &looseWait, 500*time.Millisecond)
	b := archiveOf(t, inTar{name: "report.pdf", text: "pdf"})
	var put *reviewer
	nested := r.s.tasks.nested
	r.s.tasks.nested = func(p string) ([]string, error) { // the clear has the workspace's lock by now, and waits for agentMu next
		if put == nil {
			put = f.put(t, "claude", false, b)
			if !eventually(func() bool {
				if r.s.agentMu.TryLock() {
					r.s.agentMu.Unlock()
					return false
				}
				return true
			}) {
				t.Error("the put doesn't get as far as its locks")
			}
		}
		return nested(p)
	}
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Errorf("the clear: %v", rep)
	}
	if put == nil {
		t.Fatal("the clear looked for no nested subvolume")
	}
	if got, want := put.last(), refusal("busy", "a snapshot, an undo or a clear of the workspace runs, so nothing was put. Run the command again in a minute"); got != want {
		t.Errorf("the put: %s\nwant %s", got, want)
	}
	if got, want := f.put(t, "claude", false, b).last(), `{"bytes":3,"files":1,"left":0,"more":0,"ok":true,"paths":["/workspace/report.pdf"],"wasClean":true}`; got != want {
		t.Errorf("the same put after the clear: %s\nwant %s", got, want)
	}
}

// The SHA-256 in the audit log is the one that sha256sum's own lines have.
func TestWorkFilesSum(t *testing.T) {
	r := newFilesRig(t)
	r.put(t, "claude", false, archiveOf(t, inTar{name: "b/z", text: "1"}, inTar{name: "b-", text: "2"}, inTar{name: "B", text: "3"}, inTar{name: "ä", text: "4"})).last()
	out, err := exec.Command("sh", "-c", `cd "$1" && find . -type f | sed 's,^\./,,' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 sha256sum | sha256sum`, "-", r.ws).Output()
	must(t, err)
	args, _ := r.of("INTENT")["args"].(map[string]any)
	if got := strings.Fields(string(out)); args["sha256"] != got[0] {
		t.Errorf("%v, and sha256sum says %v", args["sha256"], got)
	}
}

// At most 20 paths are named.
func TestWorkFilesMany(t *testing.T) {
	r := newFilesRig(t)
	var all []inTar
	for i := range 23 {
		all = append(all, inTar{name: fmt.Sprintf("%02d/%s", i, strings.Repeat("x", 200)+"/"+strings.Repeat("y", 200))})
	}
	all = append(all, inTar{name: strings.Repeat(strings.Repeat("0", 250)+"/", 10) + "deep"})
	last := r.put(t, "claude", false, archiveOf(t, all...)).last()
	if strings.Count(last, `"/workspace/`) != 20 || !strings.Contains(last, `"more":4,`) || !strings.Contains(last, `/deep","/workspace/01/x`) {
		t.Errorf("%.300s", last)
	}
	args, _ := r.of("INTENT")["args"].(map[string]any)
	names, _ := args["names"].([]any)
	if len(names) != 20 || len(names[1].(string)) != 1024 || fmt.Sprint(args["files"]) != "24" {
		t.Errorf("%d names, the second has %d bytes, of %v files", len(names), len(names[1].(string)), args["files"])
	}
}

// An archive that can't be put changes nothing: no file, no folder, no taint, no record.
func TestWorkFilesPutRefused(t *testing.T) {
	r := newFilesRig(t)
	outside := filepath.Join(t.TempDir(), "outside")
	must(t, os.Mkdir(outside, 0o755))
	r.undoRig.put(t, "report.pdf", "old")
	r.undoRig.put(t, "folder/x", "x")
	must(t, os.Symlink(outside, filepath.Join(r.ws, "out")), os.Symlink("report.pdf", filepath.Join(r.ws, "latest")))
	good := archiveOf(t, inTar{name: "a.txt", text: "a"}, inTar{name: "b.txt", text: strings.Repeat("b", 700)})
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	z.Write(good)
	z.Close()
	pdf := make([]byte, 2000)
	rand.Read(pdf)
	var many []inTar
	for i := range 10_001 {
		many = append(many, inTar{name: fmt.Sprintf("%d/", i)})
	}
	const laptop = "If tar printed an error on your laptop, that is why"
	const noTar = "what came is no tar archive. tar makes one with the options cf and -, and without z"
	const twice = "the archive has /workspace/a twice, or has a file where another one needs a folder"
	const kind = "nothing was put, since at /workspace/%s the workspace has something else: a link, a folder where a file should go, or a file where a folder should"
	const name = ": the box takes no name that is too long, isn't UTF-8 or has a control character"
	const outsideIt = " would be outside the workspace. Run tar in the folder that has the file: tar cf - -C FOLDER FILE"
	type row struct {
		name         string
		b            []byte
		word, detail string
	}
	rows := []row{
		{"nothing", nil, "bad_archive", "nothing came. " + laptop},
		{"an archive with nothing", archiveOf(t), "bad_archive", "the archive has no file. " + laptop},
		{"only what macOS adds", archiveOf(t, inTar{name: "./"}, inTar{name: "._a", text: "x"}), "bad_archive", "the archive has no file. " + laptop},
		{"a compressed one", zipped.Bytes(), "bad_archive", noTar},
		{"a large compressed one", append(zipped.Bytes(), pdf...), "bad_archive", noTar},
		{"a file as it is", []byte(strings.Repeat("a line of text\n", 100)), "bad_archive", noTar},
		{"a short file as it is", []byte("hello\n"), "bad_archive", noTar},
		{"garbage after a file", append(archiveOf(t, inTar{name: "a.txt", text: "a"})[:1024], bytes.Repeat([]byte("garbage "), 128)...), "bad_archive", "after a.txt the archive is broken: archive/tar: invalid tar header"},
		{"more after the end", append(slices.Clone(good), 'x'), "bad_archive", "more comes after the end of the archive, so nothing was put. Send one archive at a time"},
		{"a second one after the end", append(slices.Clone(good), good...), "bad_archive", "more comes after the end of the archive, so nothing was put. Send one archive at a time"},
		{"a link", archiveOf(t, inTar{name: "a", text: "a"}, inTar{name: "l", kind: tar.TypeSymlink, link: "/etc/passwd"}), "bad_archive",
			"l is a link, and the box takes only files and folders. With tar chf - in place of tar cf - your laptop sends what it leads to. If it leads nowhere, remove it"},
		{"a credential in a name", archiveOf(t, inTar{name: "ghp_0123456789abcdefghijABCDEFGHIJ012345", kind: tar.TypeFifo}), "bad_archive",
			"(a name holding a github-pat) is neither a file nor a folder, and the box takes nothing else"},
		{"a second name of a later file", archiveOf(t, inTar{name: "l", kind: tar.TypeLink, link: "a"}, inTar{name: "a", text: "a"}), "bad_archive",
			"l is a second name of a (a hard link), which the archive doesn't have before it"},
		{"a second name of a folder", archiveOf(t, inTar{name: "a/"}, inTar{name: "l", kind: tar.TypeLink, link: "a"}), "bad_archive",
			"l is a second name of a (a hard link), which the archive doesn't have before it"},
		{"a second name of the agent's file", archiveOf(t, inTar{name: "l", kind: tar.TypeLink, link: "report.pdf"}), "bad_archive",
			"l is a second name of report.pdf (a hard link), which the archive doesn't have before it"},
		{"a file that GNU tar got twice", archiveOf(t, inTar{name: "a", text: "a"}, inTar{name: "a", kind: tar.TypeLink, link: "a"}), "bad_archive", twice},
		{"a device", archiveOf(t, inTar{name: "null", kind: tar.TypeChar}), "bad_archive", "null is neither a file nor a folder, and the box takes nothing else"},
		{"a FIFO", archiveOf(t, inTar{name: "p", kind: tar.TypeFifo}), "bad_archive", "p is neither a file nor a folder, and the box takes nothing else"},
		{"a way out", archiveOf(t, inTar{name: "a", text: "a"}, inTar{name: "a/../../x", text: "x"}), "bad_name", "../x" + outsideIt},
		{"a folder outside", archiveOf(t, inTar{name: "../"}), "bad_name", ".." + outsideIt},
		{"a path from the root", archiveOf(t, inTar{name: "/etc/cron.d/x", text: "x"}), "bad_name", "/etc/cron.d/x" + outsideIt},
		{"a control character", archiveOf(t, inTar{name: "a\x1b[2J", text: "x"}), "bad_name", `/workspace/a\x1b[2J` + name},
		{"a long name", archiveOf(t, inTar{name: strings.Repeat("n", 256), text: "x"}), "bad_name", "/workspace/" + strings.Repeat("n", 256) + name},
		{"a name twice", archiveOf(t, inTar{name: "a", text: "1"}, inTar{name: "./a", text: "2"}), "bad_archive", twice},
		{"a file and a folder", archiveOf(t, inTar{name: "a/b", text: "1"}, inTar{name: "a", text: "2"}), "bad_archive", twice},
		{"too many", archiveOf(t, many...), "too_many", "the archive has more than 10000 files and folders, and the box takes no more at once. Put them into one file with tar, and send that"},
		{"a folder for a file", archiveOf(t, inTar{name: "folder", text: "x"}), "other_kind", fmt.Sprintf(kind, "folder")},
		{"a file for a folder", archiveOf(t, inTar{name: "report.pdf/x", text: "x"}), "other_kind", fmt.Sprintf(kind, "report.pdf/x")},
		{"a link for a file", archiveOf(t, inTar{name: "latest", text: "x"}), "other_kind", fmt.Sprintf(kind, "latest")},
		{"a link for a folder", archiveOf(t, inTar{name: "out/"}), "other_kind", fmt.Sprintf(kind, "out")},
		{"a file below a link", archiveOf(t, inTar{name: "out/x", text: "x"}), "other_kind", fmt.Sprintf(kind, "out/x")},
	}
	for at := 1; at < len(good); at += 127 { // good ends with two blocks of zeros
		middle := "the archive ends in its middle, so nothing was put. " + laptop
		if at < 512 {
			middle = noTar
		} else if at > 1536 && at < 1536+700 {
			middle = "the archive ends in the middle of b.txt, so nothing was put. " + laptop
		}
		rows = append(rows, row{fmt.Sprintf("a cut after %d of %d bytes", at, len(good)), good[:at], "bad_archive", middle})
	}
	before, taints := has(t, r.ws), r.taints(t)
	check := func(name, got, want string, records []string) {
		t.Helper()
		if got != want || len(records) > 0 {
			t.Errorf("%s: %s\nwant %s\nand the audit has %q", name, got, want, records)
		}
		if now := has(t, r.ws); now != before || r.taints(t) != taints {
			t.Fatalf("%s: the workspace has\n%s\nor another taint than before", name, now)
		}
	}
	for _, c := range rows {
		for _, replace := range []bool{false, true} {
			var got string
			_, records := r.did(func() { got = r.put(t, "claude", replace, c.b).last() })
			check(c.name, got, refusal(c.word, c.detail), records)
		}
	}
	if left := has(t, outside); left != "" {
		t.Errorf("outside there is\n%s", left)
	}

	for name, c := range map[string]struct {
		agent string
		set   func() (undo func())
		want  string
	}{
		"no agent":  {"codex", nil, refusal("no_agent", "")},
		"the fence": {"claude", func() func() { r.s.fenced.Store(true); return func() { r.s.fenced.Store(false) } }, refusal("quota_fence", "")},
		"the lock is held": {"claude", func() func() {
			was := looseWait
			looseWait = 50 * time.Millisecond
			unlock := r.s.tasks.wsLock(undoWS, time.Second)
			return func() { looseWait = was; unlock() }
		}, refusal("busy", "a snapshot, an undo or a clear of the workspace runs, so nothing was put. Run the command again in a minute")},
		"a name is taken meanwhile": {"claude", func() func() {
			r.fb.before = func(string) { r.undoRig.put(t, "b.txt", "the agent's") }
			return func() { r.fb.before = nil; must(t, os.Remove(filepath.Join(r.ws, "b.txt"))) }
		}, refusal("taken", "/workspace/b.txt is there already, so nothing was put. With --replace the new file takes its place")},
		"an undo meanwhile": {"claude", func() func() {
			r.fb.before = func(string) { must(t, os.Rename(r.ws, r.ws+".old"), os.Mkdir(r.ws, 0o700)) }
			return func() { r.fb.before = nil; must(t, os.Remove(r.ws), os.Rename(r.ws+".old", r.ws)) }
		}, refusal("moved", "an undo or a clear has put another workspace in the place of this one meanwhile, so nothing was put. Run the command again")},
		"another agent of the name meanwhile": {"claude", func() func() {
			r.fb.before = func(string) {
				_, err := accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude"))
				must(t, err)
				_, err = accounts.Add(r.s.db, "claude", 0, time.Now())
				must(t, err)
			}
			return func() { r.fb.before = nil }
		}, refusal("no_agent", "")},
		"the disk": {"claude", func() func() {
			r.fb.fail = func(string) error { return errors.New("btrfs filesystem sync: Disk quota exceeded") }
			return func() { r.fb.fail = nil }
		}, refusal("disk_full", "the disk limit of the agent is too small for this, or the box's disk is full, so nothing was put")},
	} {
		undo := func() {}
		if c.set != nil {
			undo = c.set()
		}
		var got string
		_, records := r.did(func() { got = r.put(t, c.agent, false, good).last() })
		undo()
		check(name, got, c.want, records)
	}
	for _, err := range []error{syscall.EDQUOT, syscall.ENOSPC} {
		if got := whyNot(&fs.PathError{Op: "write", Path: "x", Err: err}).Error(); !strings.HasPrefix(got, "the disk limit of the agent is too small") {
			t.Errorf("%v: %s", err, got)
		}
	}
}

// Without its records a put puts nothing, and one that fails in its middle says how far it came.
func TestWorkFilesPutRecords(t *testing.T) {
	r := newFilesRig(t)
	good := archiveOf(t, inTar{name: "a", text: "a"}, inTar{name: "b", text: "b"})
	ack, down := r.s.audit, ""
	r.s.audit = func(m map[string]any) error {
		if m["type"] == down {
			return errors.New("auditd is down")
		}
		return ack(m)
	}
	for _, c := range []struct{ down, want, has string }{
		{"INTENT", `{"error":"audit: the INTENT was not ACKed, nothing was done: auditd is down","ok":false}`, ""},
		{"TAINT", `{"error":"audit: the TAINT was not ACKed, nothing was put: auditd is down","ok":false}`, ""},
		{"RESULT", `{"bytes":2,"files":2,"left":0,"more":0,"ok":true,"paths":["/workspace/a","/workspace/b"],"wasClean":true}`, "a b"},
	} {
		down = c.down
		got := r.put(t, "claude", false, good).last()
		names, err := filepath.Glob(filepath.Join(r.ws, "*"))
		must(t, err)
		for i := range names {
			names[i] = filepath.Base(names[i])
		}
		if got != c.want || strings.Join(names, " ") != c.has {
			t.Errorf("without its %s: %s, and the workspace has %q\nwant %s and %q", c.down, got, names, c.want, c.has)
		}
		if b := r.of("RESULT"); c.down == "TAINT" && (b["status"] != "failed" || b["detail"] != "audit: the TAINT was not ACKed, nothing was put: auditd is down") {
			t.Errorf("the put without its TAINT ended so: %v", b)
		}
	}
	down = ""

	good = archiveOf(t, inTar{name: "c", text: "c"}, inTar{name: "d", text: "d"})
	r.s.audit = func(m map[string]any) error {
		if m["type"] == "TAINT" { // after Check
			r.undoRig.put(t, "d", "the agent's")
		}
		return ack(m)
	}
	const part = "only 1 of 2 files got into the workspace, which is tainted now: link d: file exists. agentbox workspace show lists what is there. To send all of them again, add --replace"
	if got, want := r.put(t, "claude", false, good).last(), `{"error":"`+part+`","ok":false}`; got != want {
		t.Errorf("a name that is taken at the end: %s\nwant %s", got, want)
	}
	if got := r.of("RESULT"); got["status"] != "failed" || got["detail"] != part {
		t.Errorf("its RESULT: %v", got)
	}
	r.s.audit = ack
	n := 0
	r.fb.fail = func(string) error {
		if n++; n == 2 {
			return errors.New("no")
		}
		return nil
	}
	if got, want := r.put(t, "claude", false, archiveOf(t, inTar{name: "e"})).last(), `{"error":"all is in the workspace, but a power cut may take it back: no","ok":false}`; got != want {
		t.Errorf("a sync that fails: %s\nwant %s", got, want)
	}
	r.fb.fail = nil

	v := keepsConn(t, peer{uid: 4_000_000_000}, func(c net.Conn, p peer) {
		r.s.putFiles(c, p, request{Op: opPut, Agent: "claude"}, archiveOf(t, inTar{name: "f"}))
	})
	v.c.CloseWrite()
	if got := v.last(); !strings.HasPrefix(got, `{"error":"uid 4000000000 names no user on this box, so the audit log can't name the human: `) {
		t.Errorf("a uid with no user: %s", got)
	}
	if _, err := os.Lstat(filepath.Join(r.ws, "f")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a uid with no user put a file: %v", err)
	}
}

// A put whose client goes, or that rootd's stop ends, leaves nothing, and the next one works.
func TestWorkFilesPutEnds(t *testing.T) {
	r := newFilesRig(t)
	big := archiveOf(t, inTar{name: "a", text: "a"}, inTar{name: "big", text: strings.Repeat("x", 4<<20)})
	for name, end := range map[string]func(v *reviewer) string{
		"the client hangs up": func(v *reviewer) string { v.hangUp(); return "closed" },
		"rootd stops": func(v *reviewer) string {
			r.s.reviews.mu.Lock()
			for v := range r.s.reviews.open {
				v.end(errStopping)
			}
			r.s.reviews.mu.Unlock()
			return jsonOf(cutOff)
		},
	} {
		_, records := r.did(func() {
			v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.putFiles(c, p, request{Op: opPut, Agent: "claude"}, nil) })
			if _, err := v.c.Write(big[:3<<20]); err != nil { // more than the sockets hold, so rootd has read most of it
				t.Fatal(err)
			}
			want := end(v)
			if got := v.last(); got != want {
				t.Errorf("%s: %s, want %s", name, got, want)
			}
		})
		if got := has(t, r.ws); got != "" || len(records) > 0 {
			t.Errorf("%s: the workspace has\n%s\nand the audit %q", name, got, records)
		}
	}
	wait := reviewSend
	reviewSend = 200 * time.Millisecond
	silent := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.putFiles(c, p, request{Op: opPut, Agent: "claude"}, big[:1024]) }).last() // one file, and no word of the next
	reviewSend = wait
	if !strings.HasPrefix(silent, `{"error":"nothing came for 200ms, so the box has ended the call. `) || !strings.HasSuffix(silent, `"reason":"silent"}`) || has(t, r.ws) != "" {
		t.Errorf("a client that sends nothing more: %s\nthe workspace has\n%s", silent, has(t, r.ws))
	}
	// a stop once all has come, before a name is there
	r.fb.before = func(string) {
		r.s.reviews.mu.Lock()
		defer r.s.reviews.mu.Unlock()
		for v := range r.s.reviews.open {
			v.end(errStopping)
		}
	}
	var got string
	_, records := r.did(func() { got = r.put(t, "claude", false, big).last() })
	if r.fb.before = nil; got != jsonOf(cutOff) || has(t, r.ws) != "" || len(records) > 0 {
		t.Errorf("a stop before the names: %s\nthe workspace has\n%s\nand the audit %q", got, has(t, r.ws), records)
	}
	if got := r.put(t, "claude", false, big).last(); !strings.Contains(got, `"files":2,`) {
		t.Errorf("the next one: %s", got)
	}
}

// Of two puts of one name at once, one gets it.
func TestWorkFilesPutTwo(t *testing.T) {
	r := newFilesRig(t)
	var vs []*reviewer
	for i := range 4 {
		vs = append(vs, r.put(t, "claude", false, archiveOf(t, inTar{name: "x", text: fmt.Sprint(i)})))
	}
	won := ""
	for i, v := range vs {
		if got := v.last(); strings.Contains(got, `"ok":true`) {
			won += fmt.Sprint(i)
		} else if !strings.Contains(got, `"reason":"taken"`) {
			t.Error(got)
		}
	}
	if b := mustRead(t, filepath.Join(r.ws, "x")); string(b) != won {
		t.Errorf("%q got it, and it has %q", won, b)
	}
}

// fill makes what the tests of get and show look at, and gives a file's text that is larger than what the sockets hold.
func (r *filesRig) fill(t *testing.T) (pdf string) {
	t.Helper()
	b := make([]byte, 3<<20)
	rand.Read(b)
	pdf = string(b)
	r.undoRig.put(t, "report.pdf", pdf)
	r.undoRig.put(t, "data/2026/a.csv", "1,2\n")
	r.undoRig.put(t, "data/2026/"+strings.Repeat("long", 60), "long")
	r.undoRig.put(t, "data/run.sh", "#!/bin/sh\n")
	r.undoRig.put(t, "data-2/other", "other")
	r.undoRig.put(t, "data/a\x1b[2J", "a name for the terminal")
	r.undoRig.put(t, "data/b\x1b/x", "and one below such a folder")
	old := time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)
	must(t, os.Chmod(filepath.Join(r.ws, "data/run.sh"), 0o700), os.Mkdir(filepath.Join(r.ws, "data/empty"), 0o700), os.Symlink("/etc/passwd", filepath.Join(r.ws, "data/link")),
		syscall.Mkfifo(filepath.Join(r.ws, "data/pipe"), 0o600), os.Symlink("data", filepath.Join(r.ws, "latest")), os.Chtimes(filepath.Join(r.ws, "data/2026/a.csv"), old, old))
	return pdf
}

// #1138: a file or a folder of the workspace comes as a tar archive, which the laptop's own tar takes. Links don't come, and neither do names that
// a terminal can't show. The audit log has who took what, and the workspace stays as it is.
func TestWorkFilesGet(t *testing.T) {
	r := newFilesRig(t)
	pdf := r.fill(t)
	before := has(t, r.ws)
	const left = `"/workspace/data/a\\x1b[2J","/workspace/data/b\\x1b","/workspace/data/link","/workspace/data/pipe"`
	data := strings.Join([]string{"data drwxr-xr-x", "data/2026 drwxr-xr-x", "data/2026/a.csv -rw-r--r-- " + sha("1,2\n"), "data/2026/" + strings.Repeat("long", 60) + " -rw-r--r-- " + sha("long"),
		"data/empty drwxr-xr-x", "data/run.sh -rwxr-xr-x " + sha("#!/bin/sh\n")}, "\n")
	for _, c := range []struct {
		at, path     string
		files, bytes int // as the first line has them, before the box looks at the names
		sent, size   int
		left, want   string
	}{
		{"report.pdf", "report.pdf", 1, len(pdf), 1, len(pdf), "", "report.pdf -rw-r--r-- " + sha(pdf)},
		{"/workspace/data/2026/a.csv", "data/2026/a.csv", 1, 4, 1, 4, "", "a.csv -rw-r--r-- " + sha("1,2\n")},
		{"./data/../data/2026/", "data/2026", 2, 8, 2, 8, "", strings.ReplaceAll(strings.Join(strings.Split(data, "\n")[1:4], "\n"), "data/2026", "2026")},
		{"data", "data", 5, 68, 3, 18, left, data},
		{"data/empty", "data/empty", 0, 0, 0, 0, "", "empty drwxr-xr-x"},
		{"/workspace", ".", 7, len(pdf) + 73, 5, len(pdf) + 23, left + `,"/workspace/latest"`, strings.Replace(data, "data/empty", "data/empty", 1) + "\ndata-2 drwxr-xr-x\ndata-2/other -rw-r--r-- " + sha("other") +
			"\nreport.pdf -rw-r--r-- " + sha(pdf)},
	} {
		var first, last string
		var file []byte
		calls, records := r.did(func() { first, file, last = r.get(t, "claude", c.at).whole() })
		if want := fmt.Sprintf(`{"bytes":%d,"files":%d,"ok":true,"stream":true,"tainted":false}`, c.bytes, c.files); first != want {
			t.Errorf("%s: %s\nwant %s", c.at, first, want)
		}
		if want := strings.Replace(fmt.Sprintf(`{"bytes":%d,"files":%d,"left":[%s],"more":0,"ok":true}`, c.size, c.sent, c.left), "[]", cmp.Or(map[bool]string{c.left == "": "null"}[true], "[]"), 1); last != want {
			t.Errorf("%s: %s\nwant %s", c.at, last, want)
		}
		if want := []string{"INTENT workspace.get admin", "RESULT executed"}; !slices.Equal(records, want) || len(calls) > 0 {
			t.Errorf("%s: the audit has %q, want %q; btrfs ran %q", c.at, records, want, calls)
		}
		if b := r.of("INTENT"); b["agent"] != "claude" || jsonOf(b["args"]) != fmt.Sprintf(`{"agent":"claude","bytes":%d,"files":%d,"path":"%s"}`, c.bytes, c.files, c.path) {
			t.Errorf("%s: its INTENT: %v", c.at, b)
		}
		dir := t.TempDir()
		tr := exec.Command("tar", "xf", "-", "-C", dir)
		tr.Stdin = bytes.NewReader(file)
		if out, err := tr.CombinedOutput(); err != nil || len(out) > 0 {
			t.Errorf("%s: tar says %v %s", c.at, err, out)
		}
		lines := func(s string) []string { return slices.Sorted(strings.SplitSeq(s, "\n")) }
		if got := has(t, dir); !slices.Equal(lines(got), lines(c.want)) {
			t.Errorf("%s: the laptop has\n%s\nwant\n%s", c.at, got, c.want)
		}
		if c.path == "data/2026" {
			if fi, err := os.Stat(filepath.Join(dir, "2026/a.csv")); err != nil || fi.ModTime().Unix() != 1580702706 {
				t.Errorf("a.csv is of %v, %v", fi.ModTime(), err)
			}
			if fi, err := os.Stat(filepath.Join(dir, "2026")); err != nil || time.Since(fi.ModTime()) > time.Hour { // the agent made it just now
				t.Errorf("the folder is of %v, %v", fi.ModTime(), err)
			}
		}
	}
	if after := has(t, r.ws); after != before {
		t.Errorf("a get changes the workspace:\n%s\nbefore it:\n%s", after, before)
	}
	r.taint(t)
	if first, _, _ := r.get(t, "claude", "data").whole(); !strings.Contains(first, `"tainted":true`) {
		t.Errorf("of a tainted workspace: %s", first)
	}
}

// What goes out comes back in as it was.
func TestWorkFilesThereAndBack(t *testing.T) {
	r := newFilesRig(t)
	r.fill(t)
	must(t, os.RemoveAll(filepath.Join(r.ws, "latest")), os.RemoveAll(filepath.Join(r.ws, "data/a\x1b[2J")), os.RemoveAll(filepath.Join(r.ws, "data/b\x1b")),
		os.Remove(filepath.Join(r.ws, "data/link")), os.Remove(filepath.Join(r.ws, "data/pipe")), os.Chmod(filepath.Join(r.ws, "data/run.sh"), 0o755), os.Chmod(filepath.Join(r.ws, "data/empty"), 0o755))
	before := has(t, r.ws)
	_, file, _ := r.get(t, "claude", ".").whole()
	es, err := os.ReadDir(r.ws)
	must(t, err)
	for _, e := range es {
		must(t, os.RemoveAll(filepath.Join(r.ws, e.Name())))
	}
	if got := r.put(t, "claude", false, file).last(); !strings.Contains(got, `"ok":true`) {
		t.Fatal(got)
	}
	if after := has(t, r.ws); after != before {
		t.Errorf("the workspace has\n%s\nwant\n%s", after, before)
	}
}

// Whoever asks for what can't come gets to know why.
func TestWorkFilesGetRefused(t *testing.T) {
	r := newFilesRig(t)
	pdf := r.fill(t)
	const badPath = "the path must be one in the workspace, such as report.pdf or /workspace/report.pdf"
	gone := func(p string) string {
		return refusal("no_file", p+" isn't there. agentbox workspace show lists what is")
	}
	link := " is a link, and the box follows none"
	for at, want := range map[string]string{
		"nothing": gone("/workspace/nothing"), "data/nothing": gone("/workspace/data/nothing"), "dat": gone("/workspace/dat"), "data/2026/a.csv/x": refusal("no_file", "/workspace/data/2026/a.csv is no folder, and the box follows no link"),
		"latest": refusal("no_file", "/workspace/latest"+link), "latest/run.sh": refusal("no_file", "/workspace/latest is no folder, and the box follows no link"),
		"data/link": refusal("no_file", "/workspace/data/link"+link), "data/pipe": refusal("no_file", "/workspace/data/pipe is neither a file nor a folder"),
		"/etc/passwd": refusal("bad_path", badPath), "../codex/x": refusal("bad_path", badPath), "/workspace/../etc": refusal("bad_path", badPath), "..": refusal("bad_path", badPath),
		"/": refusal("bad_path", badPath), "/workspaces/x": refusal("bad_path", badPath), "a\x1b": refusal("bad_path", badPath), strings.Repeat("x/", 600): refusal("bad_path", badPath),
	} {
		var first string
		_, records := r.did(func() { first, _, _ = r.get(t, "claude", at).whole() })
		if first != want || len(records) > 0 {
			t.Errorf("get %q: %s\nwant %s\nand the audit has %q", at, first, want, records)
		}
		if got := jsonOf(r.s.showFiles("claude", at)); got != want {
			t.Errorf("show %q: %s\nwant %s", at, got, want)
		}
	}
	if first, _, _ := r.get(t, "codex", ".").whole(); first != refusal("no_agent", "") {
		t.Errorf("no agent: %s", first)
	}
	v := keepsConn(t, peer{uid: 4_000_000_000}, func(c net.Conn, p peer) { r.s.getFiles(c, p, request{Op: opGet, Agent: "claude", Path: "data"}) })
	if first, _, _ := v.whole(); !strings.HasPrefix(first, `{"error":"uid 4000000000 names no user on this box`) {
		t.Errorf("a uid with no user: %s", first)
	}
	ack := r.s.audit
	r.s.audit = func(m map[string]any) error { return errors.New("auditd is down") }
	if first, _, _ := r.get(t, "claude", "data").whole(); first != `{"error":"audit: the INTENT was not ACKed, nothing was done: auditd is down","ok":false}` {
		t.Errorf("without its INTENT: %s", first)
	}
	r.s.audit = ack

	// in its middle
	for name, c := range map[string]struct {
		do   func(v *reviewer)
		last string // "" if nobody hears it
		want string // its RESULT
	}{
		"the client goes": {func(v *reviewer) { v.hangUp() }, "", "the client is gone"},
		"rootd stops": {func(*reviewer) {
			r.s.reviews.mu.Lock()
			for v := range r.s.reviews.open {
				v.end(errStopping)
			}
			r.s.reviews.mu.Unlock()
		}, jsonOf(cutOff), "rootd is stopping"},
		"the file gets shorter": {func(*reviewer) { must(t, os.Truncate(filepath.Join(r.ws, "report.pdf"), 1<<20)) },
			refusal("changed", "/workspace/report.pdf got shorter while the box sent it. Run the command again"), "/workspace/report.pdf got shorter while the box sent it. Run the command again"},
	} {
		r.undoRig.put(t, "report.pdf", pdf)
		v := r.get(t, "claude", "report.pdf")
		if first := v.next().raw; !strings.Contains(first, `"stream":true`) {
			t.Fatalf("%s: %s", name, first)
		}
		v.in.Peek(1) // the box has read the first MiB of the file, and waits for somebody to take it
		c.do(v)
		if c.last != "" {
			if _, last := v.file(); last != c.last {
				t.Errorf("%s: %s\nwant %s", name, last, c.last)
			}
		}
		<-v.ended
		if b := r.of("RESULT"); b["status"] != "failed" || b["detail"] != c.want {
			t.Errorf("%s: its RESULT: %v", name, b)
		}
	}
}

// What changes under a get, and what it leaves out, past the number that it names.
func TestWorkFilesGetChanges(t *testing.T) {
	r := newFilesRig(t)
	r.undoRig.put(t, "d/a", "a")
	var out bytes.Buffer
	g, w := &gotten{}, tar.NewWriter(&out)
	err := under(t.Context(), r.ws, "d", func(e wsfs.Entry) error {
		if e.Name == "a" { // the agent changes it after the walk has listed it
			must(t, os.Remove(filepath.Join(r.ws, "d/a")))
			must(t, g.add(w, e, "."))
			must(t, os.Mkdir(filepath.Join(r.ws, "d/a"), 0o700))
			must(t, g.add(w, e, "."))
			must(t, os.Remove(filepath.Join(r.ws, "d/a")), os.Symlink("/etc/passwd", filepath.Join(r.ws, "d/a")))
		}
		return g.add(w, e, ".")
	})
	if must(t, err); g.files != 0 || !slices.Equal(g.left, []string{"/workspace/d/a", "/workspace/d/a"}) {
		t.Errorf("%+v", g)
	}
	r.undoRig.put(t, "text", "a")
	err = under(t.Context(), r.ws, "text", func(e wsfs.Entry) error { // and before show opens it
		must(t, os.Remove(filepath.Join(r.ws, "text")), os.Mkdir(filepath.Join(r.ws, "text"), 0o700))
		return showText(reply{}, e)
	})
	if no := (*reviewRefusal)(nil); !errors.As(err, &no) || no.word != "changed" {
		t.Errorf("a file that show finds as a folder: %v", err)
	}
	for _, put := range []func(p string) error{os.Remove, func(p string) error { return errors.Join(os.Remove(p), os.Symlink("/", p)) }, func(p string) error { return errors.Join(os.Remove(p), os.WriteFile(p, nil, 0o600)) }} {
		sub := filepath.Join(r.ws, "d/sub")
		must(t, os.RemoveAll(sub), os.Mkdir(sub, 0o700))
		err := under(t.Context(), r.ws, "d", func(e wsfs.Entry) error {
			if e.Name == "sub" { // and here before the walk goes into it
				return put(sub)
			}
			return nil
		})
		var no *reviewRefusal
		if !errors.As(err, &no) || *no != (reviewRefusal{"changed", "the workspace changed while the box read it. Run the command again"}) {
			t.Errorf("a folder that goes: %v", err)
		}
		must(t, os.RemoveAll(sub))
	}
	must(t, os.Remove(filepath.Join(r.ws, "d/a")))
	for i := range 30 {
		must(t, os.Symlink("x", filepath.Join(r.ws, "d", fmt.Sprint(i))))
	}
	if _, _, last := r.get(t, "claude", "d").whole(); strings.Count(last, "/workspace/d/") != 20 || !strings.Contains(last, `"more":10,`) {
		t.Error(last)
	}

	// what fails between two files leaves an archive without its end
	r.undoRig.put(t, "e/a", strings.Repeat("a", 3<<20))
	must(t, os.Mkdir(filepath.Join(r.ws, "e/b"), 0o700))
	v := r.get(t, "claude", "e")
	v.next()
	v.in.Peek(1)
	must(t, os.MkdirAll(filepath.Join(r.ws, "e/b"+strings.Repeat("/x", 300)), 0o700))
	file, last := v.file()
	if !strings.Contains(last, `is more than 256 directories deep","ok":false}`) || len(file) < 3<<20 || bytes.HasSuffix(file, make([]byte, 1024)) {
		t.Errorf("%d bytes came, and then %.300s", len(file), last)
	}
}

// #1138: show lists a folder, and prints the first lines of a text. It leaves no record.
func TestWorkFilesShow(t *testing.T) {
	r := newFilesRig(t)
	pdf := r.fill(t)
	line := strings.Repeat("x", 99) + "\n"
	r.undoRig.put(t, "long.txt", strings.Repeat(line, 700))
	r.undoRig.put(t, "one-line.txt", strings.Repeat("y", 70_000))
	r.undoRig.put(t, "full.txt", strings.Repeat("z", 64<<10))
	r.undoRig.put(t, "empty.txt", "")
	r.undoRig.put(t, "terminal.txt", "a\x1b[2J\xffb\n")
	r.undoRig.put(t, "zero", "text\x00text")
	for i := range 1003 {
		r.undoRig.put(t, fmt.Sprintf("many/%04d", i), "")
	}
	for at, want := range map[string]string{
		"": `{"entries":[{"name":"data","kind":"folder"},{"name":"data-2","kind":"folder"},{"name":"empty.txt","kind":"file"},{"name":"full.txt","kind":"file","bytes":65536},{"name":"latest","kind":"link"},` +
			`{"name":"long.txt","kind":"file","bytes":70000},{"name":"many","kind":"folder"},{"name":"one-line.txt","kind":"file","bytes":70000},{"name":"report.pdf","kind":"file","bytes":` + fmt.Sprint(len(pdf)) +
			`},{"name":"terminal.txt","kind":"file","bytes":8},{"name":"zero","kind":"file","bytes":9}],"more":0,"ok":true}`,
		"/workspace/data": `{"entries":[{"name":"2026","kind":"folder"},{"name":"a\\x1b[2J","kind":"file","bytes":23},{"name":"b\\x1b","kind":"folder"},{"name":"empty","kind":"folder"},` +
			`{"name":"link","kind":"link"},{"name":"pipe","kind":"other"},{"name":"run.sh","kind":"file","bytes":10}],"more":0,"ok":true}`,
		"data/empty":      `{"entries":[],"more":0,"ok":true}`,
		"data/2026/a.csv": `{"bytes":4,"cut":false,"ok":true,"text":"1,2\n"}`,
		"long.txt":        `{"bytes":70000,"cut":true,"ok":true,"text":` + jsonOf(strings.Repeat(line, 655)) + `}`,
		"one-line.txt":    `{"bytes":70000,"cut":true,"ok":true,"text":` + jsonOf(strings.Repeat("y", 64<<10)) + `}`,
		"full.txt":        `{"bytes":65536,"cut":false,"ok":true,"text":` + jsonOf(strings.Repeat("z", 64<<10)) + `}`,
		"empty.txt":       `{"bytes":0,"cut":false,"ok":true,"text":""}`,
		"terminal.txt":    `{"bytes":8,"cut":false,"ok":true,"text":"a\u001b[2J\ufffdb\n"}`,
		"zero":            refusal("no_text", "/workspace/zero is no text. agentbox workspace get brings it to your laptop"),
	} {
		var got reply
		_, records := r.did(func() {
			got = r.s.admin(request{Op: opShow, Agent: "claude", Path: at}, peer{uid: uint32(os.Getuid())})
		})
		if jsonOf(got) != want || len(records) > 0 {
			t.Errorf("show %q: %.1500s\nwant %.1500s\nand the audit has %q", at, jsonOf(got), want, records)
		}
	}
	got := r.s.showFiles("claude", "many")
	if all := got["entries"].([]shownEntry); len(all) != 1000 || all[999].Name != "0999" || got["more"] != 3 {
		t.Errorf("%d entries, the last is %v, and %v more", len(all), all[len(all)-1], got["more"])
	}
	if got := jsonOf(r.s.showFiles("codex", "")); got != refusal("no_agent", "") {
		t.Errorf("no agent: %s", got)
	}
}

// The admins' socket takes the three calls, and rootd.sock, which agents reach, takes none.
func TestWorkFilesServe(t *testing.T) {
	r := newFilesRig(t)
	pdf := r.fill(t)
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	start := func(sock string, req reply, more []byte) *reviewer {
		cli, srv := pair(t)
		v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), ended: make(chan struct{})}
		go func() { r.s.serve(sock, srv); close(v.ended) }()
		cli.Write(append(encode(req), more...)) // fails if rootd has closed on a peer that is no admin by then
		return v
	}
	get := reply{"op": opGet, "agent": "claude", "path": "report.pdf"}
	put := reply{"op": opPut, "agent": "claude"}
	show := reply{"op": opShow, "agent": "claude", "path": "data/2026/a.csv"}
	if first, file, last := start(sockAdmin, get, nil).whole(); !strings.Contains(first, `"files":1,`) || len(file) < len(pdf) || last != fmt.Sprintf(`{"bytes":%d,"files":1,"left":null,"more":0,"ok":true}`, len(pdf)) {
		t.Errorf("get: %s, %d bytes, %s", first, len(file), last)
	}
	v := start(sockAdmin, put, archiveOf(t, inTar{name: "new", text: pdf}))
	v.c.CloseWrite()
	if got := v.last(); !strings.Contains(got, `"paths":["/workspace/new"]`) || sha(string(mustRead(t, filepath.Join(r.ws, "new")))) != sha(pdf) {
		t.Errorf("put: %s", got)
	}
	v = start(sockAdmin, show, nil)
	v.c.CloseWrite()
	if got := v.last(); got != `{"bytes":4,"cut":false,"ok":true,"text":"1,2\n"}` {
		t.Errorf("show: %s", got)
	}
	v = start(sockAdmin, get, nil)
	v.next()
	v.c.Close()
	select {
	case <-v.ended:
	case <-time.After(20 * time.Second):
		t.Fatal("a client that goes: rootd still serves it")
	}
	for name, req := range map[string]reply{"get": get, "put": put, "show": show} {
		v = start(sockGate, req, nil)
		v.c.CloseWrite() // rootd.sock takes the next request on the same connection
		if got := v.last(); got != `{"ok":false,"reason":"bad_request"}` {
			t.Errorf("rootd.sock: %s: %s", name, got)
		}
	}
	asIDs(t, nil, map[string]uint32{"agentbox-admin": uint32(os.Getgid()) + 1})
	for name, req := range map[string]reply{"get": get, "put": put, "show": show} {
		if got := start(sockAdmin, req, nil).last(); got != "closed" {
			t.Errorf("no admin: %s: %s", name, got)
		}
	}
}

// paths names what is in a folder only if that is one thing.
func TestUnpackedPaths(t *testing.T) {
	for want, all := range map[string]map[string]bool{
		"a":         {"a": false},
		"a/b/c":     {"a": true, "a/b": true, "a/b/c": false},
		"a/b":       {"a": true, "a/b": true, "a/b/c": false, "a/b/d": false},
		"a/b c":     {"a": true, "a/b": true, "c": false},
		"a b d/e/f": {"d/e/f": true, "b": false, "a": true, "a/x": false, "a/y": true, "d": true, "d/e": true},
		"":          {},
	} {
		before := maps.Clone(all)
		if got := strings.Join((&unpacked{all: all}).paths(), " "); got != want || !maps.Equal(all, before) {
			t.Errorf("%v: %q, want %q", before, got, want)
		}
	}
	sum := sha256.Sum256(nil)
	if got := (&unpacked{}).sum(); got != hex.EncodeToString(sum[:]) {
		t.Error(got)
	}
}
