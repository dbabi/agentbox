package quota

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// #117: a new subvolume is in the qgroup of its agent from the start, so no power cut can come between the two.
func TestEnsureSubvol(t *testing.T) {
	bin, p := t.TempDir(), filepath.Join(t.TempDir(), "store")
	log := filepath.Join(bin, "log")
	if err := os.WriteFile(filepath.Join(bin, "btrfs"), []byte("#!/bin/sh\necho \"$@\" >> "+log+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := EnsureSubvol(p, 7); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(log); err != nil || string(b) != "subvolume create -i 1/7 "+p+"\n" {
		t.Errorf("btrfs %s(%v)", b, err)
	}
}

// Past's step runs with the override on, and again if another caller's end stopped it, but not for good; then it is off.
func TestPast(t *testing.T) {
	override.path = filepath.Join(t.TempDir(), "quota_override")
	t.Cleanup(func() { override.path = "" })
	if err := os.WriteFile(override.path, []byte("0"), 0o600); err != nil { // sysfs has the file
		t.Fatal(err)
	}
	is := func(want string) {
		t.Helper()
		if b, err := os.ReadFile(override.path); err != nil || string(b) != want {
			t.Errorf("override %q %v, want %s", b, err, want)
		}
	}
	for _, c := range []struct {
		err  error
		n    int // the tries that end with err
		runs int
	}{{nil, 1, 1}, {syscall.EDQUOT, 2, 3}, {syscall.EDQUOT, pastTries, pastTries}, {errBtrfs, 2, 3}, {syscall.EBUSY, 1, 1}} {
		runs := 0
		err := Past(func() error {
			is("1")
			if runs++; runs <= c.n {
				return c.err
			}
			return nil
		})
		if want := c.err; runs != c.runs || c.runs > c.n && err != nil || c.runs == c.n && !errors.Is(err, want) {
			t.Errorf("%v, %d times: ran %d times, then %v", c.err, c.n, runs, err)
		}
		is("0")
	}

	// PastIfFull runs its step within the limits first
	for _, c := range []struct {
		err  error
		want string // the override in each run
	}{{nil, "0"}, {syscall.EDQUOT, "01"}, {errBtrfs, "01"}, {syscall.EBUSY, "0"}} {
		var saw string
		err := PastIfFull(func() error {
			b, _ := os.ReadFile(override.path)
			if saw += string(b); len(saw) == 1 {
				return c.err
			}
			return nil
		})
		if saw != c.want || (err != nil) != (c.err == syscall.EBUSY) {
			t.Errorf("%v at first: the override was %s, then %v", c.err, saw, err)
		}
		is("0")
	}
}

// #741: Lifted gives a service room in a full 2/0 for one more try, and none if 2/0 has it already. Then the limit is as it was. What 2/0
// references it reads after a sync, since the count is that of the last commit.
func TestLifted(t *testing.T) {
	d := t.TempDir()
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	limit := func() string { b, _ := os.ReadFile(filepath.Join(d, "limit")); return strings.TrimSpace(string(b)) }
	put("btrfs", `#!/bin/sh
cd "${0%/*}" || exit
[ "$*" != "$(cat fails)" ] || { echo "ERROR: no" >&2; exit 1; }
case "$*" in
"filesystem sync /var/lib/agentbox") cat held >counted ;;
"--format=json qgroup show "*) printf '{"qgroup-show":[{"qgroupid":"2/0","referenced":%s,"max_referenced":%s,"exclusive":0,"max_exclusive":"none"}]}' "$(cat counted)" "$(cat limit)" ;;
"qgroup limit "*" 2/0 /var/lib/agentbox") echo "$3" >limit ;;
*) echo "ERROR: $*" >&2; exit 9 ;;
esac
`)
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	const none, raised = `"none"`, "67109864"
	for _, c := range []struct{ limit, fails, in, after string }{ // in: the limit while f runs, or "" if it doesn't
		{"1000", "", raised, "1000"},
		{"1", "", raised, "1"}, // the reserve is gone
		{"67109863", "", raised, "67109863"},
		{"67109864", "", "", "67109864"}, // the room is there
		{none, "", "", none},
		{"1000", "filesystem sync /var/lib/agentbox", "", "1000"},
		{"1000", "--format=json qgroup show -p -r -e /var/lib/agentbox", "", "1000"},
		{"1000", "qgroup limit 67109864 2/0 /var/lib/agentbox", "", "1000"},
		{"1000", "qgroup limit 1000 2/0 /var/lib/agentbox", raised, raised},
	} {
		put("held", "1000")
		put("counted", "0")
		put("limit", c.limit)
		put("fails", c.fails)
		in := ""
		if err := Lifted(func() { in += limit() }); (err != nil) != (c.fails != "") || in != c.in || limit() != c.after {
			t.Errorf("a limit of %s, %q fails: f ran with %q, then %s and %v", c.limit, c.fails, in, limit(), err)
		}
	}
}

// errBtrfs is what run returns when a full quota stops the btrfs command.
var errBtrfs = errors.New("btrfs subvolume delete /x: exit status 1: ERROR: Could not destroy subvolume/snapshot: Disk quota exceeded")

func TestLimits(t *testing.T) {
	const G = 1 << 30
	for _, c := range []struct{ size, reserve, cas uint64 }{
		{35 * G, 4 * G, 35 * G / 10}, // 10% is 3.5 GiB: the 4 GiB floor wins
		{100 * G, 10 * G, 10 * G},
		{2000 * G, 200 * G, 200 * G},
	} {
		if r := Reserve(c.size); r != c.reserve || CASMax(c.size) != c.cas {
			t.Errorf("size %d: reserve %d cas %d", c.size, r, CASMax(c.size))
		}
	}
}

// #738: cas/'s limit is budgets.toml's cas.max_bytes, 0 being 10% of the pool, read at each Ensure and Verify; a file
// that doesn't parse reads as the defaults, as accounts.CacheMax reads it.
func TestCASMax(t *testing.T) {
	const G = 1 << 30
	old := budgetsPath
	t.Cleanup(func() { budgetsPath = old })
	budgetsPath = filepath.Join(t.TempDir(), "budgets.toml")
	for _, c := range []struct {
		file string
		want uint64
	}{{"", 10 * G}, {"cas.max_bytes = 0\n", 10 * G}, {"cas.max_bytes = 1073741824\n", G}, {"cas.max_bytes = -1\n", 10 * G}} {
		if c.file != "" {
			if err := os.WriteFile(budgetsPath, []byte(c.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := CASMax(100 * G); got != c.want {
			t.Errorf("%q: %d, want %d", c.file, got, c.want)
		}
	}
}

// #209: 2/0's limit leaves the reserve free whatever lives outside 2/0. A 64 GiB pool with 9 GiB outside 2/0 and
// 20 GiB in it: 35 GiB free, so 2/0 may grow by 35 - 6.4 GiB, not up to 57.6 GiB in all.
func TestParentLimit(t *testing.T) {
	const G = 1 << 30
	size, rfer := uint64(64*G), uint64(20*G)
	free := size - 9*G - rfer
	b := Bound(size, free, rfer)
	if r := Reserve(size); b != free+rfer-r || b >= size-r {
		t.Fatalf("bound %d, want %d, under the old %d", b, free+rfer-r, size-r)
	}
	l := ParentLimit(size, free, rfer)
	if l != b-slack || l-rfer+Reserve(size)+slack != free {
		t.Fatalf("limit %d, bound %d", l, b)
	}
	// a full 2/0 at that limit leaves the reserve (and the slack) free
	if left := free - (l - rfer); left != Reserve(size)+slack {
		t.Fatalf("2/0 full: %d left, want %d", left, Reserve(size)+slack)
	}
	if ParentLimit(size, size, size) != size-Reserve(size) {
		t.Error("the limit is capped at size minus the reserve")
	}
	// usage outside 2/0 has eaten the reserve: 2/0 refuses every write, and 0 (no limit) never comes out
	if ParentLimit(size, Reserve(size)/2, rfer/100) != 1 || Bound(size, Reserve(size)/2, 0) != 0 {
		t.Error("an eaten reserve must leave 2/0 a 1-byte limit")
	}
	for _, c := range []struct {
		cur, want, bound uint64
		keep             bool
	}{
		{l, l, b, true},
		{0, l, b, false},               // no limit at all
		{l + slack/2 + 1, l, b, false}, // near the bound: the next writes outside 2/0 may take it below the limit (#1082)
		{l + slack/2, l, b, true},      // half of the slack is left
		{l - 2*slack, l, b, true},      // a little below: not worth a rewrite
		{l - 2*slack - 1, l, b, false}, // outside usage shrank: give 2/0 the space back
		{1, 1, 0, true},                // the reserve is gone and 2/0 already refuses writes
		{1, l, b, false},               // space came back
		{l, 1, 0, false},               // the reserve went
	} {
		if got := keep(c.cur, c.want, c.bound); got != c.keep {
			t.Errorf("keep(%d, %d, %d) = %v", c.cur, c.want, c.bound, got)
		}
	}
}

// btrfs-progs 6.17.1 --format=json qgroup show -p -r -e, trimmed
const show = `{"__header": {"version": "1"}, "qgroup-show": [
 {"qgroupid": "0/5", "referenced": 16384, "max_referenced": "none", "exclusive": 16384, "max_exclusive": "none", "path": "", "parents": [], "children": []},
 {"qgroupid": "0/269", "referenced": 16384, "max_referenced": "none", "exclusive": 16384, "max_exclusive": 3757886668, "path": "@var_lib_agentbox/cas", "parents": ["2/0"], "children": []},
 {"qgroupid": "0/272", "referenced": 16384, "max_referenced": "none", "exclusive": 16384, "max_exclusive": "none", "path": "", "parents": ["1/999", "2/0"], "children": []},
 {"qgroupid": "2/0", "referenced": 114688, "max_referenced": 33283899392, "exclusive": 114688, "max_exclusive": "none", "path": "", "parents": [], "children": ["0/269"]}]}`

// #220, #950: ntfy's directory and agentboxd's two lie outside 2/0, each with its own exclusive limit. One in 2/0, one
// with another limit or none, and one whose id can't be read each fail Verify and `agentbox quota check`, which name it.
func TestCheckOwned(t *testing.T) {
	ids := map[string]string{"/var/lib/ntfy": "0/259", "/var/lib/agentbox/state": "0/263", "/var/lib/agentbox/memory": "0/264"}
	rootID := func(p string) (string, error) {
		if ids[p] == "" {
			return "", errors.New("no such subvolume: " + p)
		}
		return ids[p], nil
	}
	good := func() map[string]Qgroup {
		return map[string]Qgroup{"0/259": {MaxExcl: 256 << 20}, "0/263": {MaxExcl: 1 << 30}, "0/264": {MaxExcl: 1 << 30}, "1/9": {Parents: []string{"2/0"}}, "2/0": {MaxRfer: 1}}
	}
	if err := checkOwned(good(), rootID); err != nil {
		t.Fatal(err)
	}
	for p, id := range ids {
		for name, q := range map[string]Qgroup{"in 2/0": {MaxExcl: good()[id].MaxExcl, Parents: []string{"2/0"}}, "in a group of 2/0": {MaxExcl: good()[id].MaxExcl, Parents: []string{"1/9"}},
			"no limit": {}, "a lower limit": {MaxExcl: good()[id].MaxExcl - 1}} {
			qs := good()
			qs[id] = q
			if err := checkOwned(qs, rootID); err == nil || !strings.Contains(err.Error(), p) {
				t.Errorf("%s, %s: %v", p, name, err)
			}
		}
		delete(ids, p)
		if err := checkOwned(good(), rootID); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("%s, not there: %v", p, err)
		}
		ids[p] = id
	}
	for _, p := range Members {
		if ids[p] != "" {
			t.Errorf("%s is a member of 2/0 too, which Ensure puts it in at each boot", p)
		}
	}
}

// #1167: a store may hold all but its limit, counted with what a snapshot shares. One that reaches it, or whose id can't be
// read, is named.
func TestFits(t *testing.T) {
	qs, ids := map[string]Qgroup{}, map[string]string{}
	for i, o := range owned {
		ids[o.dir] = fmt.Sprintf("0/%d", 300+i)
		qs[ids[o.dir]] = Qgroup{Rfer: o.max - 1, Excl: 1, MaxExcl: o.max}
	}
	rootID := func(p string) (string, error) {
		if ids[p] == "" {
			return "", errors.New("no such subvolume: " + p)
		}
		return ids[p], nil
	}
	if err := fits(qs, rootID); err != nil {
		t.Fatal(err)
	}
	for _, o := range owned {
		id, q := ids[o.dir], qs[ids[o.dir]]
		qs[id] = Qgroup{Rfer: o.max, Excl: 1, MaxExcl: o.max}
		if err := fits(qs, rootID); err == nil || !strings.Contains(err.Error(), o.dir) {
			t.Errorf("%s, full: %v", o.dir, err)
		}
		qs[id], ids[o.dir] = q, ""
		if err := fits(qs, rootID); err == nil || !strings.Contains(err.Error(), o.dir) {
			t.Errorf("%s, not there: %v", o.dir, err)
		}
		ids[o.dir] = id
	}
}

func TestParseShow(t *testing.T) {
	qs, err := parseShow([]byte(show))
	if err != nil {
		t.Fatal(err)
	}
	if q := qs["2/0"]; q.Rfer != 114688 || q.MaxRfer != 33283899392 || q.MaxExcl != 0 || len(q.Parents) != 0 {
		t.Errorf("2/0: %+v", q)
	}
	if q := qs["0/269"]; q.Excl != 16384 || q.MaxExcl != 3757886668 || q.MaxRfer != 0 || !q.hasParent(Parent) {
		t.Errorf("0/269: %+v", q)
	}
	if !qs["0/272"].hasParent("2/0") || !qs["0/272"].hasParent("1/999") || qs["0/5"].hasParent(Parent) {
		t.Error("parents")
	}
	for _, bad := range []string{`{"qgroup-show": []}`, `{"qgroup-show": [{"qgroupid": "2/0", "max_referenced": "lots"}]}`, `not json`} {
		if _, err := parseShow([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// #758: an agent's room is what its own limit leaves, or the shared stores' if that is less, and never below zero.
func TestAgentRoom(t *testing.T) {
	for _, c := range []struct{ excl, max, rfer, parent, want uint64 }{
		{30, 100, 500, 1000, 70}, {30, 100, 960, 1000, 40}, {120, 100, 500, 1000, 0}, {30, 100, 1200, 1000, 0}, {30, 100, 500, 0, 70},
	} {
		qs := map[string]Qgroup{"1/7": {Excl: c.excl, MaxExcl: c.max}, Parent: {Rfer: c.rfer, MaxRfer: c.parent}}
		if got, err := agentRoom(qs, 7); err != nil || got != c.want {
			t.Errorf("%+v: %d, %v", c, got, err)
		}
	}
	if _, err := agentRoom(map[string]Qgroup{"1/7": {}, Parent: {MaxRfer: 1}}, 7); err == nil {
		t.Error("an agent with no limit has room")
	}
}

func TestParseMode(t *testing.T) {
	for s, want := range map[string]string{
		"Quotas on /var/lib/agentbox:\n  Enabled: no\n": "",
		"Quotas on /var/lib/agentbox:\n  Enabled:                 yes\n  Mode:                    qgroup (full accounting)\n  Inconsistent:            no\n": "qgroup",
		"Quotas on /x:\n  Enabled: yes\n  Mode: squota (simple accounting)\n":                                                                                "squota",
	} {
		if got, err := parseMode(s); err != nil || got != want {
			t.Errorf("parseMode(%q) = %q, %v; want %q", s, got, err, want)
		}
	}
	if _, err := parseMode("Quotas on /x:\n  Enabled: yes\n"); err == nil {
		t.Error("enabled with no mode accepted")
	}
}

func TestParseNested(t *testing.T) {
	out := "ID 260 gen 12 top level 259 path @var_lib_agentbox_data/workspaces/a/x\nID 261 gen 13 top level 259 path @var_lib_agentbox_data/workspaces/a/y z\n"
	if got := parseNested(out); len(got) != 2 || got[1] != "@var_lib_agentbox_data/workspaces/a/y z" {
		t.Errorf("parseNested: %q", got)
	}
	if got := parseNested(""); len(got) != 0 {
		t.Errorf("empty list: %q", got)
	}
}

// #209: Verify finds every subvolume below data/ (258 here) that 2/0 doesn't count, from `btrfs subvolume list` as
// btrfs-progs 6.17.1 prints it: a snapshot or workspace through its 1/N counts, and so does an archive straight under
// 2/0; one nested deeper with no parent, or a leftover whose 1/N lost its own parent, does not. state/ (259) is not
// below data/.
func TestOutside(t *testing.T) {
	const list = "ID 256 gen 40 top level 5 path @\nID 257 gen 41 top level 5 path @var_lib_agentbox\n" +
		"ID 258 gen 42 top level 5 path @var_lib_agentbox_data\nID 259 gen 43 top level 257 path @var_lib_agentbox/state\n" +
		"ID 260 gen 44 top level 258 path @var_lib_agentbox_data/workspaces/a\n" +
		"ID 261 gen 45 top level 258 path @var_lib_agentbox_data/agents/a/snapshots/snap 1\n" +
		"ID 262 gen 46 top level 260 path @var_lib_agentbox_data/workspaces/a/nested\n" +
		"ID 263 gen 47 top level 258 path @var_lib_agentbox_data/archive/agent-2/workspace\n" +
		"ID 264 gen 48 top level 258 path @var_lib_agentbox_data/workspaces/b.undo-s\n"
	svs, err := parseList(list)
	if err != nil || len(svs) != 9 || svs[5].path != "@var_lib_agentbox_data/agents/a/snapshots/snap 1" || svs[5].parent != "258" {
		t.Fatalf("parseList: %+v %v", svs, err)
	}
	qs := map[string]Qgroup{"0/258": {Parents: []string{"2/0"}}, "0/259": {}, "0/260": {Parents: []string{"1/1"}},
		"0/261": {Parents: []string{"1/1"}}, "0/262": {}, "0/263": {Parents: []string{"2/0"}}, "0/264": {Parents: []string{"1/3"}},
		"1/1": {Parents: []string{"2/0"}}, "1/3": {}}
	if got := outside(svs, qs, "258"); len(got) != 2 || got[0].id != "262" || got[1].id != "264" {
		t.Errorf("outside 2/0: %+v", got)
	}
	for _, bad := range []string{"ID 260 gen 44 level 258 path x\n", "ID x top level 5 path y\n", "ID 260 gen 44 top level 258\n", "garbage\n"} {
		if _, err := parseList(bad); err == nil {
			t.Errorf("parseList accepted %q", bad)
		}
	}
	if svs, err := parseList(""); err != nil || len(svs) != 0 {
		t.Errorf("empty list: %+v %v", svs, err)
	}
}

func TestParseUUID(t *testing.T) {
	const s = "Label: none  uuid: 3f1c2a9e-5b7d-4e8a-9c0f-1a2b3c4d5e6f\n\tTotal devices 1 FS bytes used 2.10GiB\n"
	if u, err := parseUUID(s); err != nil || u != "3f1c2a9e-5b7d-4e8a-9c0f-1a2b3c4d5e6f" {
		t.Fatalf("got %q %v", u, err)
	}
	for _, bad := range []string{"", "Label: none  uuid: ../../x\n", "uuid:3f1c2a9e-5b7d-4e8a-9c0f-1a2b3c4d5e6f"} {
		if u, err := parseUUID(bad); err == nil {
			t.Errorf("%q: got %q", bad, u)
		}
	}
}

// #209: Dropped waits for each dropped subvolume's level-0 qgroup to leave sysfs, the step where Linux may mark
// qgroups inconsistent; a qgroup that stays is an error once the wait is up.
func TestQgroupsGone(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "0_258"), 0o755)
	t0 := time.Now()
	go func() { time.Sleep(300 * time.Millisecond); os.Remove(filepath.Join(dir, "0_258")) }()
	if err := qgroupsGone(dir, []string{"258", "300"}, 5*time.Second); err != nil || time.Since(t0) < 300*time.Millisecond {
		t.Fatalf("after %v: %v", time.Since(t0), err)
	}
	os.Mkdir(filepath.Join(dir, "0_272"), 0o755)
	if err := qgroupsGone(dir, []string{"272"}, 200*time.Millisecond); err == nil {
		t.Fatal("a qgroup that stays must be an error")
	}
	if err := qgroupsGone(filepath.Join(dir, "none"), []string{"5"}, 0); err != nil { // quotas off: no qgroups dir
		t.Fatal(err)
	}
}

// #516: Counting's probe. Running accounting counts the probe file at the commit; accounting that Linux left off
// counts nothing, so the referenced count stays as it was. A probe file that a stopped rootd left goes first, with a
// commit, or the new probe's commit would free as many bytes as it adds. The qgroup is named as rootID names it, and
// its count is read from its sysfs dir, 0_<id>.
func TestCounting(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "0_261"), 0o755); err != nil {
		t.Fatal(err)
	}
	const id = "0/261"
	ref, probe := filepath.Join(dir, "0_261", "referenced"), filepath.Join(dir, "qgroup-probe")
	const base = 16384
	on, count, commits := true, uint64(base), 0
	write := func() { os.WriteFile(ref, []byte(strconv.FormatUint(count, 10)+"\n"), 0o644) }
	write()
	commit := func() error { // the qgroup's count after a commit: the subvolume's base, plus the probe file once counted
		commits++
		if on {
			count = base
			if fi, err := os.Stat(probe); err == nil {
				count += uint64(fi.Size())
			}
		}
		write()
		return nil
	}
	if ok, err := counting(dir, id, probe, commit); !ok || err != nil {
		t.Fatalf("accounting on: %v %v", ok, err)
	}
	if _, err := os.Stat(probe); !errors.Is(err, fs.ErrNotExist) || count != base || commits != 2 {
		t.Fatalf("after the probe: file %v, count %d, %d commits", err, count, commits)
	}
	on = false
	if ok, err := counting(dir, id, probe, commit); ok || err != nil {
		t.Fatalf("accounting off: %v %v", ok, err)
	}
	on = true
	os.WriteFile(probe, make([]byte, probeBytes), 0o600)
	commit()
	if ok, err := counting(dir, id, probe, commit); !ok || err != nil || count != base {
		t.Fatalf("with a leftover probe file: %v %v, count %d", ok, err, count)
	}
	if _, err := counting(dir, "0/262", probe, commit); err == nil {
		t.Fatal("a count that can't be read must be an error")
	}
	if _, err := counting(dir, id, probe, func() error { return errors.New("sync: input/output error") }); err == nil {
		t.Fatal("a commit that fails must be an error")
	}
}

// #516: Rescan runs again while a rescan leaves the flag at 0 but a probe write goes uncounted, rescanTries times at
// most, then fails ErrAccountingOff. A flag still set after a rescan is the caller's, with no probe, and so is a
// probe that fails.
func TestRescanCounted(t *testing.T) {
	errProbe := errors.New("open /var/lib/agentbox/control/qgroup-probe: no space left on device")
	var rescans, probes int
	var flag bool
	var counted []bool
	var probeErr error
	rescan := func() error { rescans++; return nil }
	inconsistent := func() (bool, error) { return flag, nil }
	counting := func() (bool, error) {
		probes++
		if probeErr != nil {
			return false, probeErr
		}
		ok := len(counted) == 0 || counted[0]
		if len(counted) > 0 {
			counted = counted[1:]
		}
		return ok, nil
	}
	for _, c := range []struct {
		name            string
		flag            bool
		counted         []bool
		probeErr        error
		rescans, probes int
		err             error
	}{
		{"counted at once", false, nil, nil, 1, 1, nil},
		{"counted after a second rescan", false, []bool{false}, nil, 2, 2, nil},
		{"never counted", false, []bool{false, false, false}, nil, rescanTries, rescanTries, ErrAccountingOff},
		{"the flag still set", true, nil, nil, 1, 0, nil},
		{"a probe that fails", false, nil, errProbe, 1, 1, errProbe},
	} {
		rescans, probes, flag, counted, probeErr = 0, 0, c.flag, c.counted, c.probeErr
		err := rescanCounted(rescan, inconsistent, counting)
		if rescans != c.rescans || probes != c.probes || (c.err == nil) != (err == nil) || c.err == ErrAccountingOff && !errors.Is(err, ErrAccountingOff) {
			t.Errorf("%s: %d rescans, %d probes, %v", c.name, rescans, probes, err)
		}
	}
	if err := rescanCounted(func() error { return errors.New("rescan: quota not enabled") }, inconsistent, counting); err == nil {
		t.Error("a rescan that fails must be an error")
	}
}

// #516: a stale qgroup is a level-0 one in sysfs (in memory) with no item on disk, as Linux 7.0 leaves one when a
// dropped snapshot's qgroup leaves its 1/N with a rescan needed. Higher levels and the dir's files are none.
func TestStale(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"0_5", "0_272", "0_276", "0_285", "1_1", "2_0"} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
	}
	for _, f := range []string{"inconsistent", "drop_subtree_threshold", "0_999"} { // a file is no qgroup
		os.WriteFile(filepath.Join(dir, f), []byte("0\n"), 0o644)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	qs := map[string]Qgroup{"0/5": {}, "0/272": {}, "1/1": {}, "2/0": {}}
	if got := stale(ents, qs); !slices.Equal(got, []string{"0/276", "0/285"}) {
		t.Fatalf("stale %q", got)
	}
}

// #516: Rescan's wait for the drops is bounded. Linux drops a deleted subvolume only once no process holds it open, so
// a `btrfs subvolume sync` can wait for good while the fence is up; past dropWait the rescan runs anyway. A sync that
// fails is an error.
func TestSyncDropsBounded(t *testing.T) {
	bound := dropWait
	defer func() { dropWait = bound }()
	dropWait = 100 * time.Millisecond
	t0 := time.Now()
	if err := syncDrops("sleep", "30"); err != nil || time.Since(t0) > 10*time.Second {
		t.Fatalf("a sync that waits for good: %v after %v", err, time.Since(t0))
	}
	// the syncs below end on their own, under Rescan's own bound: a loaded host can take past 100 ms to start and
	// end sh, and a sync that fails would then read as one that still waits (#804)
	dropWait = bound
	if err := syncDrops("sh", "-c", "exit 0"); err != nil {
		t.Fatalf("a sync that ends: %v", err)
	}
	if err := syncDrops("sh", "-c", "echo 'ERROR: cannot find' >&2; exit 1"); err == nil || !strings.Contains(err.Error(), "cannot find") {
		t.Fatalf("a sync that fails: %v", err)
	}
}

// #453: Freed wakes the drop with a sync first, and ends with one, after which the counts are right. A step that fails ends it.
func TestFreed(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "btrfs"), []byte(`#!/bin/sh
echo "$*" >>"${0%/*}/calls"
[ $(wc -l <"${0%/*}/calls") != "$FAILS" ] || { echo "ERROR: no" >&2; exit 1; }
`), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	calls := []string{"filesystem sync " + Agentbox, "subvolume sync " + Agentbox, "filesystem sync " + Agentbox}
	for fails := range 4 {
		t.Setenv("FAILS", strconv.Itoa(fails))
		os.Remove(filepath.Join(d, "calls"))
		err := Freed()
		b, _ := os.ReadFile(filepath.Join(d, "calls"))
		want := calls
		if fails > 0 {
			want = calls[:fails]
		}
		if got := strings.Split(strings.TrimSpace(string(b)), "\n"); (err != nil) != (fails > 0) || !slices.Equal(got, want) {
			t.Errorf("step %d fails: %v, %q", fails, err, got)
		}
	}
}

// #1090: Held is what each subvolume holds, in the order asked, once a sync brought the counts up to date. One that is gone holds nothing,
// and each step that fails is an error.
func TestHeld(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "btrfs"), []byte(`#!/bin/sh
echo "$1 $2" >>"${0%/*}/calls"
[ $(wc -l <"${0%/*}/calls") != "$FAILS" ] || { echo "ERROR: no" >&2; exit 1; }
case "$1 $2" in
"--format=json qgroup") cat "${0%/*}/show" ;;
"inspect-internal rootid") [ -e "$3" ] || { echo "ERROR: no such file" >&2; exit 1; }; echo "${3##*-}" ;;
esac
`), 0o755); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(d, "a-269"), filepath.Join(d, "b-272")
	for p, s := range map[string]string{a: "", b: "", filepath.Join(d, "show"): `{"qgroup-show": [
 {"qgroupid": "0/269", "referenced": 300, "max_referenced": "none", "exclusive": 30, "max_exclusive": "none", "parents": ["1/7"]},
 {"qgroupid": "0/272", "referenced": 500, "max_referenced": "none", "exclusive": 50, "max_exclusive": "none", "parents": ["1/7"]}]}`} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, c := range []struct {
		fails string // the step that fails
		paths []string
		want  string
	}{
		{"0", []string{b, a}, "[500 50 300 30]"}, {"0", []string{filepath.Join(d, "gone-269"), a}, "[0 0 300 30]"}, {"0", nil, "[]"},
		{"1", []string{b, a}, ""}, {"2", []string{b, a}, ""}, {"3", []string{b, a}, ""}, {"4", []string{b, a}, ""},
	} {
		t.Setenv("FAILS", c.fails)
		os.Remove(filepath.Join(d, "calls"))
		held, err := Held(c.paths...)
		calls, _ := os.ReadFile(filepath.Join(d, "calls"))
		got := []uint64{}
		for _, q := range held {
			got = append(got, q.Rfer, q.Excl)
		}
		if (err != nil) != (c.want == "") || err == nil && (fmt.Sprint(got) != c.want || !strings.HasPrefix(string(calls), "filesystem sync\n--format=json qgroup\n")) {
			t.Errorf("%q, step %s fails: %v, %v, want %s; after %q", c.paths, c.fails, got, err, c.want, calls)
		}
	}
}

// TestWaiting: what writers wait to take of the pool's data space is btrfs's own two counts, and a count it can't read
// is an error, never no bytes (#29).
func TestWaiting(t *testing.T) {
	d := t.TempDir()
	if n, err := waiting(d); err == nil {
		t.Errorf("no counts: %d", n)
	}
	os.WriteFile(filepath.Join(d, "bytes_may_use"), []byte("4096\n"), 0o644)
	if n, err := waiting(d); err == nil {
		t.Errorf("one count: %d", n)
	}
	os.WriteFile(filepath.Join(d, "bytes_reserved"), []byte("8192\n"), 0o644)
	os.WriteFile(filepath.Join(d, "bytes_used"), []byte("1\n"), 0o644)
	if n, err := waiting(d); err != nil || n != 12288 {
		t.Errorf("waiting = %d, %v", n, err)
	}
	os.WriteFile(filepath.Join(d, "bytes_reserved"), []byte("x"), 0o644)
	if n, err := waiting(d); err == nil {
		t.Errorf("a count that is no number: %d", n)
	}
}
