package depdiff

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// realTrees are the trees that a tool made in one of its layouts, one install after the other (testdata/trees.py).
func realTrees(t *testing.T, layout string) (list []files) {
	b, err := os.ReadFile("testdata/" + layout + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var steps []map[string]any
	if err := json.Unmarshal(b, &steps); err != nil {
		t.Fatal(err)
	}
	var heads []string // of pnpm's scripts: the data has only their sums
	for _, head := range readScripts(t).Heads {
		heads = append(heads, "#!/bin/sh\n# "+sumOf(head)[:12]+"\n", head)
	}
	now := files{}
	for _, step := range steps {
		changed := files{}
		for rel, v := range step {
			switch v := v.(type) {
			case nil:
				changed[rel] = gone
			case string:
				changed[rel] = v
			case []any:
				changed[rel] = map[any]string{"link": link, "run": run}[v[0]] + strings.NewReplacer(heads...).Replace(v[1].(string))
			}
		}
		now = now.with(changed)
		list = append(list, now)
	}
	return list
}

// The report has to tell what each install brought as new and changed packages, with no drift and no anomaly. The same install with one more change by hand
// has one drift: an edit in a package that stayed as it was, a new file in one, a new package, or a new command.
func TestRealTrees(t *testing.T) {
	installs := [][]string{ // what each one brings, in every layout
		{"new npm @types/ms 0.7.34", "new npm is-odd 1.0.0", "new npm kind-of 3.2.2", "new npm loose-envify 1.3.1", "new npm react 18.2.0", "new npm use-sync-external-store 1.2.0",
			"new npm is-buffer 1.1.6", "new npm is-number 3.0.0", "new npm js-tokens 3.0.2"},
		{"changed npm is-odd 1.0.0 to 2.0.0", "changed npm is-number 3.0.0 to 4.0.0"},
		{"new npm isobject 3.0.1", "changed npm loose-envify 1.3.1 to 1.4.0"},
		{"changed npm react 18.2.0 to 18.3.1"},
		{"new npm is-even 1.0.0", "new npm is-odd 0.1.2", "routine npm isobject 3.0.1"},
	}
	for _, layout := range []string{"bun", "bun-isolated", "pnpm", "pnpm-hoisted", "yarn"} {
		t.Run(layout, func(t *testing.T) {
			was := files{}
			for i, now := range realTrees(t, layout) {
				want := installs[i]
				if i == 0 && layout == "yarn" { // react gets a newer one of its own
					want = slices.Concat(want, []string{"new npm loose-envify 1.4.0", "new npm js-tokens 4.0.0"})
				}
				base, snap := t.TempDir(), t.TempDir()
				was.put(t, base)
				now.put(t, snap)
				// tell is the report's lines, and of each one the class and the package.
				tell := func(now files) (lines, brief []string) {
					lines = strings.Split(strings.TrimSuffix(show(report(t, base, snap, "", was, now)), "\n"), "\n")
					for _, line := range lines {
						_, rest, _ := strings.Cut(line, "): ")
						pkg, _, _ := strings.Cut(rest, ", ")
						brief = append(brief, line[:strings.IndexAny(line, ", ")]+" "+pkg)
					}
					return lines, brief
				}
				lines, brief := tell(now)
				for _, w := range want {
					if !slices.Contains(brief, w) {
						t.Errorf("install %d: no %q in\n%s", i+1, w, strings.Join(lines, "\n"))
					}
				}
				for n, b := range brief {
					isTools := strings.HasPrefix(b, "new npm .") // a list that the tool keeps for itself
					if strings.HasPrefix(b, "drift") || strings.HasPrefix(b, "anomaly") || strings.HasPrefix(b, "new") && !isTools && !slices.Contains(want, b) {
						t.Errorf("install %d: %s", i+1, lines[n])
					}
				}

				byHand := func(rel, text string) {
					t.Helper()
					more := files{rel: text}
					more.put(t, snap)
					withIt, itsBrief := tell(now.with(more))
					drifts := 0
					for n, line := range withIt {
						if strings.HasPrefix(line, "drift") && strings.Contains(line+" ", " "+rel+" ") {
							drifts++
						} else if !strings.HasPrefix(line, "routine") && !slices.Contains(brief, itsBrief[n]) {
							drifts = -99
						}
					}
					if drifts != 1 {
						t.Errorf("install %d, with %s by hand:\n%s\nwithout:\n%s", i+1, rel, strings.Join(withIt, "\n"), strings.Join(lines, "\n"))
					}
					if err := os.Remove(filepath.Join(snap, rel)); err != nil {
						t.Fatal(err)
					}
					if old := now[rel]; old != "" {
						files{rel: old}.put(t, snap)
					}
				}
				byHand("node_modules/planted/index.js", "x")
				byHand("node_modules/.bin/planted", run+"#!/bin/sh\n")
				byHand("node_modules/.bin/planted", link+"../kind-of/LICENSE")
				edits := 0
				for rel, text := range now {
					dir, name := path.Split(rel)
					if text == gone || text != was[rel] || strings.HasPrefix(text, link) || !strings.Contains(dir, "node_modules/") {
						continue
					}
					if strings.HasSuffix(dir, "/.bin/") {
						byHand(rel, text+" ")
					} else if name == "package.json" { // the package stayed as it was
						byHand(rel, text+" ")
						byHand(dir+"planted.js", "x")
						edits++
					}
				}
				if edits < 3 && i > 0 {
					t.Errorf("install %d left only %d packages as they were", i+1, edits)
				}
				was = now
			}
		})
	}
}
