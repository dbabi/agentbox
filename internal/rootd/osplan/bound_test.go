package osplan

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

// TestBound: a closure read back from its row's bound inputs is the one the planner bound (#29): its entries must hash
// to the closure hash, and its snapshot must be one dir's name. Its build has apt's own actions, each .deb at its bound
// hash, the end state by its digest, and rootd's number, which must be above every one on disk.
func TestBound(t *testing.T) {
	x, _ := index(t)
	p := Plan{Kind: KindHost, BaseGen: 3, BaseDpkg: sumOf("status"), Entries: []Entry{
		{"Inst", "hello", "arm64", "2.10-5", "2.10-6", "ubuntu/resolute-security", ops.UbuntuArchiveKey},
		{"Remv", "libfoo", "all", "1:1.0-1", "", "", ""},
		{"Inst", "sha256only", "arm64", "", "1.0", "ubuntu/resolute", ops.UbuntuArchiveKey}},
		Debs:     []Deb{{"hello_2.10-6_arm64.deb", 6, "sha512", sum512("hello6")}, {"sha256only_1.0_arm64.deb", 4, "sha256", sumOf("s256")}},
		EndState: []string{"hello:arm64=2.10-6", "sha256only:arm64=1.0"}, Lists: map[string]string{"ubuntu/resolute": sumOf("r")}, Snapshot: "lists-0123456789abcdef0123456789abcdef"}
	m, err := p.Bound()
	if err != nil {
		t.Fatal(err)
	}
	raw := func(edit func(m map[string]any)) []byte {
		c := maps.Clone(m)
		edit(c)
		b, _ := json.Marshal(c)
		return b
	}
	b, err := ParseBound(raw(func(map[string]any) {}))
	if err != nil || !slices.Equal(b.Entries, p.Entries) || !slices.Equal(b.Debs, p.Debs) || b.BaseGen != 3 || b.BaseDpkg != p.BaseDpkg || b.DebBytes() != 10 {
		t.Fatalf("ParseBound = %+v, %v", b, err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"another version":     func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["version"] = "2.10-7" },
		"another hash":        func(m map[string]any) { m["closureHash"] = sumOf("x") },
		"no entries":          func(m map[string]any) { m["entries"] = []any{} },
		"no base":             func(m map[string]any) { m["baseGen"] = 0 },
		"no snapshot":         func(m map[string]any) { m["snapshot"] = "" },
		"a snapshot's parent": func(m map[string]any) { m["snapshot"] = ".." },
		"a snapshot path":     func(m map[string]any) { m["snapshot"] = "a/b" },
	} {
		var c map[string]any
		json.Unmarshal(raw(func(map[string]any) {}), &c)
		edit(c)
		j, _ := json.Marshal(c)
		if b, err := ParseBound(j); err == nil {
			t.Errorf("%s: ParseBound = %+v", name, b)
		}
	}
	// the unit takes only the closure it was started for
	if b, err := LoadPlan(raw(func(map[string]any) {}), b.ClosureHash); err != nil || b.BaseGen != 3 {
		t.Errorf("LoadPlan = %+v, %v", b, err)
	}
	if _, err := LoadPlan(raw(func(map[string]any) {}), sumOf("x")); err == nil {
		t.Error("LoadPlan took a closure under another hash")
	}
	if _, err := LoadPlan(raw(func(m map[string]any) { m["snapshot"] = "" }), b.ClosureHash); err == nil {
		t.Error("LoadPlan took a closure ParseBound refuses")
	}
	// a workbench's row binds its base image, whose digest names a file, and nothing of the host (#758)
	w := p
	w.Kind, w.BaseImage = KindWorkbench, sumOf("image")
	if m, err = w.Bound(); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(m)); !slices.Equal(got, []string{"baseImage", "closureHash", "debs", "entries", "snapshot"}) {
		t.Errorf("a workbench binds %q", got)
	}
	if got, err := ParseWorkbench(raw(func(map[string]any) {})); err != nil || got.BaseImage != w.BaseImage || got.Snapshot != w.Snapshot ||
		!slices.Equal(got.Entries, w.Entries) || !slices.Equal(got.Debs, w.Debs) || !slices.Equal(got.Actions(), b.Actions()) {
		t.Errorf("ParseWorkbench = %+v, %v", got, err)
	}
	for _, img := range []any{nil, "", "sha256:" + sumOf("image"), sumOf("image")[:62] + "/a", 7} {
		if got, err := ParseWorkbench(raw(func(m map[string]any) { m["baseImage"] = img })); err == nil {
			t.Errorf("base image %v: ParseWorkbench = %+v", img, got)
		}
	}
	if _, err := ParseWorkbench(raw(func(m map[string]any) { m["closureHash"] = sumOf("x") })); err == nil {
		t.Error("ParseWorkbench took a closure under another hash")
	}
	if _, err := ParseBound(raw(func(map[string]any) {})); err == nil {
		t.Error("ParseBound took a workbench's closure")
	}
	// the stanza of hello says 12 KiB; sha256only's says nothing, so its .deb's 4 bytes count
	if n, err := b.InstalledBytes(x); err != nil || n != 12<<10+4 {
		t.Errorf("InstalledBytes = %d, %v", n, err)
	}
	gone := b
	gone.Entries = []Entry{{"Inst", "hello", "arm64", "", "9", "", ""}}
	if n, err := gone.InstalledBytes(x); err == nil {
		t.Errorf("a version the snapshot doesn't list takes %d", n)
	}

	j := b.Job("gen-9", "/cas/debs/d", "/os/lists")
	sim := "Inst hello [2.10-5] (2.10-6 x [arm64])\nRemv libfoo [1:1.0-1]\nInst sha256only (1.0 x [arm64])\n"
	acts, err := gens.ParseSim([]byte(sim))
	if err != nil || !gens.SameActions(acts, j.Actions) || !slices.Equal(gens.AptArgs(j.Actions), []string{"hello=2.10-6", "libfoo-", "sha256only=1.0"}) {
		t.Errorf("the job's actions %+v (%v)", j.Actions, err)
	}
	if want := []gens.DebSum{{File: "hello_2.10-6_arm64.deb", Algo: "SHA512", Hash: sum512("hello6")}, {File: "sha256only_1.0_arm64.deb", Algo: "SHA256", Hash: sumOf("s256")}}; !slices.Equal(j.Debs, want) {
		t.Errorf("the job's .debs %+v", j.Debs)
	}
	snap := filepath.Join("/os/lists", p.Snapshot)
	if j.Gen != "gen-9" || j.BaseGen != "gen-3" || j.BaseDpkg != p.BaseDpkg || j.DebsDir != "/cas/debs/d" || j.ListsDir != snap+"/lists" || j.EtcDir != snap+"/etc" {
		t.Errorf("the job %+v", j)
	}
	if !j.End(p.EndState) || j.End([]string{"hello:arm64=2.10-6"}) || j.End(nil) {
		t.Error("the job's end state is not the bound one")
	}
}
