package quota

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
		{l + slack + 1, l, b, false},   // above the bound: outside usage grew into the reserve
		{l + slack, l, b, true},        // at the bound: the reserve is still whole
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

func TestParseShow(t *testing.T) {
	qs, err := parseShow([]byte(show))
	if err != nil {
		t.Fatal(err)
	}
	if q := qs["2/0"]; q.Rfer != 114688 || q.MaxRfer != 33283899392 || q.MaxExcl != 0 || len(q.Parents) != 0 {
		t.Errorf("2/0: %+v", q)
	}
	if q := qs["0/269"]; q.MaxExcl != 3757886668 || q.MaxRfer != 0 || !q.hasParent(Parent) {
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
	go func() { time.Sleep(300 * time.Millisecond); os.Remove(filepath.Join(dir, "0_258")) }()
	t0 := time.Now()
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
