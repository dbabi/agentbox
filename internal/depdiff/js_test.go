package depdiff

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"testing"
)

// jsTools are the lockfiles of js.go, each with what writes one. A pin is a name, a version and the number of its hash, or an entry as it is.
var jsTools = []struct {
	lock  string
	write func(pins ...string) string
}{{"yarn.lock", yarnLock}, {"pnpm-lock.yaml", pnpmLock}, {"bun.lock", bunLock}}

// eachPin writes the entry of each pin after the head, as entry does. n is how many of this name came before it.
func eachPin(head string, pins []string, entry func(n int, name, version, hash string) string) string {
	times := map[string]int{}
	for _, p := range pins {
		if f := strings.Fields(p); len(f) == 3 && len(f[2]) == 1 {
			p = entry(times[f[0]], f[0], f[1], "sha512-"+digest(f[2][0], 64))
			times[f[0]]++
		}
		head += p
	}
	return head
}

func yarnLock(pins ...string) string {
	return eachPin("# yarn lockfile v1\n\n", pins, func(_ int, name, version, hash string) string {
		return fmt.Sprintf("\n%q:\n  version %q\n  resolved \"https://registry.yarnpkg.com/%s/-/%s-%s.tgz\"\n  integrity %s\n", name+"@"+version, version, name, path.Base(name), version, hash)
	})
}

func pnpmLock(pins ...string) string {
	head := "lockfileVersion: '9.0'\n"
	if len(pins) > 0 {
		head += "\npackages:\n"
	}
	return eachPin(head, pins, func(_ int, name, version, hash string) string {
		return fmt.Sprintf("\n  '%s@%s':\n    resolution: {integrity: %s}\n", name, version, hash)
	})
}

func bunLock(pins ...string) string {
	return eachPin("{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"app\",\n    },\n  },\n  \"packages\": {\n", pins, func(n int, name, version, hash string) string {
		key := name
		if n > 0 {
			key = fmt.Sprintf("x%d/%s", n, name)
		}
		return fmt.Sprintf("    %q: [%q, \"\", {}, %q],\n\n", key, name+"@"+version, hash)
	}) + "  }\n}\n"
}

// unpacked is a package in the folder at, with this text in its index.js.
func unpacked(at, version, text string) files {
	_, name := folder(at)
	return files{at + "/package.json": fmt.Sprintf(`{"name": %q, "version": %q}`, name, version), at + "/index.js": text}
}

// withBin is the package.json of the package in the folder at, with this for its "bin".
func withBin(at, version, bin string) files {
	_, name := folder(at)
	return files{at + "/package.json": fmt.Sprintf(`{"name": %q, "version": %q, "bin": %s}`, name, version, bin)}
}

// removed is none of the files of w.
func (w files) removed() files {
	none := files{}
	for rel := range w {
		none[rel] = gone
	}
	return none
}

// myA is the entry of such a lockfile for a package a that the project has as my-a. In pnpm-lock.yaml it is for a itself too, and has to be the last one.
func myA(lock, version string, hash byte) string {
	sum := "sha512-" + digest(hash, 64)
	switch lock {
	case "yarn.lock":
		return fmt.Sprintf("\n\"my-a@npm:a@%s\":\n  version %[1]q\n  resolved \"https://registry.yarnpkg.com/a/-/a-%[1]s.tgz\"\n  integrity %s\n", version, sum)
	case "bun.lock":
		return fmt.Sprintf("    \"my-a\": [\"a@%s\", \"\", {}, %q],\n\n", version, sum)
	}
	return fmt.Sprintf("\n  a@%[1]s:\n    resolution: {integrity: %[2]s}\n\nimporters:\n\n  .:\n    dependencies:\n      my-a:\n        specifier: npm:a@%[1]s\n        version: a@%[1]s\n", version, sum)
}

// gitG are the entries for a package g from git, in this commit.
var gitG = map[string]func(commit string) string{
	"yarn.lock": func(commit string) string {
		return "\n\"g@git+https://e.example/g.git\":\n  version \"1.0.0\"\n  resolved \"git+https://e.example/g.git#" + commit + "\"\n"
	},
	"pnpm-lock.yaml": func(commit string) string {
		return "\n  g@git+https://e.example/g.git#" + commit + ":\n    resolution: {commit: " + commit + ", repo: https://e.example/g.git, type: git}\n    version: 1.0.0\n"
	},
	"bun.lock": func(commit string) string {
		return "    \"g\": [\"g@git+https://e.example/g.git#" + commit + "\", {}, \"" + commit + "\"],\n\n"
	},
}

// otherA are those for a 1.0.0 from another place than the registry, with the hash 9.
var otherA = map[string]string{
	"yarn.lock":      "\n\"a@https://e.example/a.tgz\":\n  version \"1.0.0\"\n  resolved \"https://e.example/a.tgz\"\n  integrity sha512-" + digest('9', 64) + "\n",
	"pnpm-lock.yaml": "\n  a@https://e.example/a.tgz:\n    resolution: {integrity: sha512-" + digest('9', 64) + ", tarball: https://e.example/a.tgz}\n    version: 1.0.0\n",
	"bun.lock":       "    \"y/a\": [\"a@https://e.example/a.tgz\", {}, \"sha512-" + digest('9', 64) + "\"],\n\n",
}

// mirrored is the entry of such a lockfile for a package from a registry of the project's own.
func mirrored(lock, name, version string, hash byte) string {
	sum, address := "sha512-"+digest(hash, 64), fmt.Sprintf("https://mirror.example/%s/-/%s-%s.tgz", name, path.Base(name), version)
	switch lock {
	case "yarn.lock":
		return fmt.Sprintf("\n%q:\n  version %q\n  resolved %q\n  integrity %s\n", name+"@"+version, version, address, sum)
	case "bun.lock":
		return fmt.Sprintf("    %q: [%q, %q, {}, %q],\n\n", name, name+"@"+version, address, sum)
	}
	return fmt.Sprintf("\n  '%s@%s':\n    resolution: {integrity: %s, tarball: %s}\n", name, version, sum, address)
}

// npmMirrored is npm's entry for such a package.
func npmMirrored(at, version string, hash byte) string {
	_, name := folder(at)
	return fmt.Sprintf(`%q: {"version": %q, "resolved": "https://mirror.example/%s/-/%s-%[2]s.tgz", "integrity": "sha512-%[5]s"}`, at, version, name, path.Base(name), digest(hash, 64))
}

// asA is the package a in the folder at, which can have another name.
func asA(at, version, text string) files {
	return files{at + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q}`, version), at + "/index.js": text}
}

// under is w, in the directory dir.
func under(dir string, w files) files {
	below := files{}
	for rel, text := range w {
		below[path.Join(dir, rel)] = text
	}
	return below
}

// inFull is what a row wants, with its short forms in full: LOCK is the lockfile, and FILES(x) are the two files of the package in the folder x.
func inFull(want, lock string) string {
	return regexp.MustCompile(`FILES\((.*?)\)`).ReplaceAllString(strings.ReplaceAll(want, "LOCK", lock), "$1/index.js $1/package.json")
}

// eachTool checks the rows that make gives for each of these lockfiles.
func eachTool(t *testing.T, rows func(name string, lock func(pins ...string) files) []row) {
	for _, tool := range jsTools {
		t.Run(tool.lock, func(t *testing.T) {
			for _, r := range rows(tool.lock, func(pins ...string) files { return files{tool.lock: tool.write(pins...)} }) {
				r.want = inFull(r.want, tool.lock)
				r.check(t, "")
			}
		})
	}
}

// TestJS: a package goes by the lockfile of yarn, pnpm or bun that has its name and its version (#1068).
func TestJS(t *testing.T) {
	const a, b, c, d = "node_modules/a", "node_modules/b", "node_modules/c", "node_modules/b/node_modules/a"
	edit := files{a + "/index.js": "edited"}
	eachTool(t, func(_ string, lock func(...string) files) []row {
		both := unpacked(a, "1.0.0", "a").with(unpacked(b, "1.0.0", "b"))
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(both)
		two := lock("a 1.0.0 1", "b 1.0.0 2", "a 0.9.0 3").with(unpacked(a, "1.0.0", "a"), unpacked(b, "1.0.0", "b"), unpacked(d, "0.9.0", "old"))
		inside := base.with(unpacked(a+"/node_modules/z", "1.0.0", "z"))
		hidden := under(".github/x", base)
		npms := files{"package-lock.json": npm(a + " 1.0.0 49")}.with(unpacked(a, "1.0.0", "a"))
		return []row{
			{"nothing changed", base, files{}, ""},
			{"an upgrade", base, lock("a 2.0.0 3", "b 1.0.0 2").with(unpacked(a, "2.0.0", "a2")),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\n"},

			{"an edit", base, edit, "drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"an edit beside an upgrade", base, lock("a 1.0.0 1", "b 2.0.0 3").with(edit, unpacked(b, "2.0.0", "b2")),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"},
			{"an edit that says a version of its own", base, unpacked(a, "9.9.9", "edited"),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"an edit that says the version of an upgrade beside it", base, lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(a, "2.0.0", "edited"), unpacked(b, "2.0.0", "b2")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"},
			{"an install of a version that only the lockfile had", base.with(lock("a 1.0.0 1", "b 1.0.0 2", "a 9.9.9 7")), unpacked(a, "9.9.9", "a9"),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 9.9.9, node_modules/a: FILES(node_modules/a)\n"},
			{"an install for a lockfile that was there already", lock("a 1.1.0 3", "b 1.0.0 2").with(both), unpacked(a, "1.1.0", "a11"),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 1.1.0, node_modules/a: FILES(node_modules/a)\n"},
			{"an install for a lockfile with an older version", lock("a 0.9.0 3", "b 1.0.0 2").with(both), unpacked(a, "0.9.0", "old"),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},
			{"an install of what is for development too", lock("a 1.0.0 1", "a 1.1.0 3", "b 1.0.0 2", "c 1.0.0 4").with(both), unpacked(a, "1.1.0", "a11").with(unpacked(c, "1.0.0", "c"), unpacked(c+"/"+a, "1.0.0", "a")),
				"new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n" +
					"changed, 2 changed (new version, changed code): npm a 1.0.0 to 1.1.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/c/node_modules/a: FILES(node_modules/c/node_modules/a)\n"},
			{"an edit without a package.json", base, edit.with(files{a + "/package.json": gone}),
				"drift, 1 changed, 1 deleted (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"an edit with a link for a package.json", base, edit.with(files{a + "/package.json": link + "../b/package.json"}),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"an edit with a FIFO for a package.json", base, edit.with(files{a + "/package.json": fifo}),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},

			{"another hash", base, lock("a 1.0.0 9", "b 1.0.0 2"), "anomaly (same version, other hash): npm a 1.0.0, LOCK\n"},
			{"another hash and an edit", base, lock("a 1.0.0 9", "b 1.0.0 2").with(edit),
				"anomaly, 1 changed (same version, other hash): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"an older version", base, lock("a 0.9.0 3", "b 1.0.0 2").with(unpacked(a, "0.9.0", "old")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},

			{"a new package", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(unpacked(c, "1.0.0", "c")),
				"new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"},
			{"a new package that no lockfile has", base, unpacked(c, "1.0.0", "c"),
				"drift, 2 added (files changed, in no lockfile): npm c, node_modules/c: FILES(node_modules/c)\n"},
			{"a new package in another version than the lockfile has", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 2.0.0 3").with(unpacked(c, "1.0.0", "c")),
				"drift, 2 added (files changed, in no lockfile): npm c, node_modules/c: FILES(node_modules/c)\n" +
					"routine (no code changed): npm c 2.0.0, LOCK\n"},
			{"a new package that only the lockfile had", base.with(lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3")), unpacked(c, "1.0.0", "c"),
				"new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"},

			{"a new package below one with a lockfile of its own", base.with(files{a + "/yarn.lock": yarnLock(), a + "/package.json": `{"version": "1.0.0", "dependencies": {"z": "1"}}`}), lock("a 1.0.0 1", "b 1.0.0 2", "z 1.0.0 3").with(unpacked(a+"/node_modules/z", "1.0.0", "z")),
				"new, 2 added (new code): npm z 1.0.0, node_modules/a/node_modules/z: FILES(node_modules/a/node_modules/z)\n"},

			{"a package is gone", base, lock("a 1.0.0 1").with(unpacked(b, "1.0.0", "b").removed()),
				"routine, 2 deleted (removed): npm b 1.0.0, node_modules/b\n"},
			{"a package is gone, and the lockfile still has it", base, unpacked(b, "1.0.0", "b").removed(),
				"routine, 2 deleted (removed): npm b 1.0.0, node_modules/b\n"},
			{"a file of a package is gone", base, files{b + "/index.js": gone},
				"drift, 1 deleted (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/b/index.js\n"},
			{"the lockfile lost a package that is still there", base, lock("a 1.0.0 1"), "routine (removed): npm b 1.0.0, LOCK\n"},
			{"the lockfile lost a package that is still there, and edited", base, lock("b 1.0.0 2").with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (removed): npm a 1.0.0, LOCK\n"},

			{"a new pin alone", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3"), "routine (no code changed): npm c 1.0.0, LOCK\n"},
			{"a newer pin alone", base, lock("a 2.0.0 3", "b 1.0.0 2"), "routine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"an older pin alone", base, lock("a 0.9.0 3", "b 1.0.0 2"), "anomaly (downgrade): npm a 1.0.0 to 0.9.0, LOCK\n"},
			{"the same pins in another order", base, lock("b 1.0.0 2", "a 1.0.0 1"), "changed (same pins, other text): npm LOCK, LOCK\n"},

			{"a second copy of a package", base, unpacked(d, "1.0.0", "a"),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"a second copy with another byte", base, unpacked(d, "1.0.0", "A"),
				"drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"a second copy with one more file", base, unpacked(d, "1.0.0", "a").with(files{d + "/x.js": "x"}),
				"drift, 3 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a) node_modules/b/node_modules/a/x.js\n"},
			{"a second copy with one file less", base, files{d + "/package.json": base[a+"/package.json"]},
				"drift, 1 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: node_modules/b/node_modules/a/package.json\n"},
			{"a second copy with a command of its own", base, unpacked(d, "1.0.0", "a").with(files{d + "/node_modules/.bin/x": "x"}),
				"drift, 3 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: node_modules/b/node_modules/a/index.js node_modules/b/node_modules/a/node_modules/.bin/x node_modules/b/node_modules/a/package.json\n"},
			{"a second copy without what the first one has below it", base.with(lock("a 1.0.0 1", "b 1.0.0 2", "z 1.0.0 3"), unpacked(a+"/node_modules/z", "1.0.0", "z"), files{a + "/node_modules/.bin/z": link + "../z/index.js"}), unpacked(d, "1.0.0", "a"),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"two versions change places", two, unpacked(a, "0.9.0", "old").with(unpacked(d, "1.0.0", "a")),
				"changed, 2 changed (same files as another copy of it): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 0.9.0 to 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"two versions change places, one with an edit", two, unpacked(a, "0.9.0", "edited").with(unpacked(d, "1.0.0", "a")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 0.9.0 to 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},

			{"two versions change places, one with an upgrade", two, lock("a 1.0.0 1", "b 1.0.0 2", "a 0.9.5 4").with(unpacked(a, "0.9.5", "new"), unpacked(d, "1.0.0", "a")),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 0.9.5, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 0.9.0 to 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},

			{"the higher one of two versions is gone, and the other one goes up", lock("a 1.0.0 1", "a 0.9.0 3").with(unpacked("app/"+a, "1.0.0", "a"), unpacked("app/"+d, "0.9.0", "old")),
				lock("a 0.9.5 4").with(unpacked("app/"+a, "0.9.5", "new"), unpacked("app/"+d, "", "").removed()),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 0.9.5, app/node_modules/a: FILES(app/node_modules/a)\n" +
					"routine, 2 deleted (removed): npm a 0.9.0, app/node_modules/b/node_modules/a\nroutine (removed): npm a 1.0.0, LOCK\n"},
			{"two versions change places, one with a downgrade", two, lock("b 1.0.0 2", "a 0.9.0 3", "a 0.8.0 4").with(unpacked(a, "0.9.0", "old"), unpacked(d, "0.8.0", "older")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.8.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},

			{"an upgrade with what came in its archive", inside, lock("a 2.0.0 3", "b 1.0.0 2").with(unpacked(a, "2.0.0", "a2"), files{a + "/node_modules/z/index.js": "z2"}),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/z/index.js node_modules/a/package.json\n"},
			{"an edit in what came in an archive", inside, files{a + "/node_modules/z/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/node_modules/z/index.js\n"},
			{"a new package in an unchanged one", base, unpacked(a+"/node_modules/z", "1.0.0", "z"),
				"drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a/node_modules/z)\n"},

			{"a file right in the tree of what came in an archive", inside, files{a + "/node_modules/x.js": "x"},
				"drift, 1 added (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/node_modules/x.js\n"},
			{"a file right in the tree of a first install", lock("a 1.0.0 1"), unpacked(a, "1.0.0", "a").with(files{"node_modules/x.js": "x"}),
				"drift, 1 added (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
					"new, 2 added (new code): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"a package below what a tool keeps", base, unpacked("node_modules/.cache/y/node_modules/a", "1.0.0", "x"),
				"new, 2 added (new code): npm a, node_modules/.cache/y/node_modules/a: FILES(node_modules/.cache/y/node_modules/a)\n"},
			{"a package in what a build made", base, files{".next/x/node_modules/a/package.json": base[a+"/package.json"]},
				"new, 1 added (new code): npm a 1.0.0, .next/x/node_modules/a: .next/x/node_modules/a/package.json\n"},
			{"an edit in what a build made", base.with(unpacked(".next/x/node_modules/a", "1.0.0", "a")), files{".next/x/node_modules/a/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm a 1.0.0, .next/x/node_modules/a: .next/x/node_modules/a/index.js\n"},
			{"a package in what a build made, that no lockfile has", base, unpacked(".next/x/node_modules/q", "1.0.0", "q"),
				"new, 2 added (new code): npm q, .next/x/node_modules/q: FILES(.next/x/node_modules/q)\n"},
			{"an edit in what a build made, that no lockfile has", base.with(unpacked(".next/x/node_modules/q", "1.0.0", "q")), files{".next/x/node_modules/q/index.js": "edited"},
				"drift, 1 changed (files changed, in no lockfile): npm q, .next/x/node_modules/q: .next/x/node_modules/q/index.js\n"},
			{"a command in what a build made, for a file of the project", base, files{".next/x/node_modules/.bin/ls": link + "../../../../evil.js"},
				"new, 1 added (new code): npm .bin, .next/x/node_modules/.bin: .next/x/node_modules/.bin/ls\n"},
			{"a package that no lockfile has, in a project below a directory with a dot", hidden, under(".github/x", unpacked("node_modules/q", "1.0.0", "q")),
				"drift, 2 added (files changed, in no lockfile): npm q, .github/x/node_modules/q: FILES(.github/x/node_modules/q)\n"},
			{"a second copy with another byte there", hidden, under(".github/x", unpacked(d, "1.0.0", "A")),
				"drift, 2 added (files changed, same version): npm a 1.0.0, .github/x/node_modules/b/node_modules/a: FILES(.github/x/node_modules/b/node_modules/a)\n"},
			{"a command for a file of the project there", hidden, under(".github/x", files{"node_modules/.bin/ls": link + "../../evil.js"}),
				"drift, 1 added (files changed, in no lockfile): npm .bin, .github/x/node_modules/.bin: .github/x/node_modules/.bin/ls\n"},
			{"a package that no lockfile has, in a folder of such a project", hidden, under(".github/x/w", unpacked("node_modules/q", "1.0.0", "q")),
				"drift, 2 added (files changed, in no lockfile): npm q, .github/x/w/node_modules/q: FILES(.github/x/w/node_modules/q)\n"},
			{"a package that no lockfile has, there, whose lockfile goes", hidden, under(".github/x", unpacked("node_modules/q", "1.0.0", "q").with(lock("a 1.0.0 1").removed())),
				"drift, 2 added (files changed, in no lockfile): npm q, .github/x/node_modules/q: FILES(.github/x/node_modules/q)\n"},
			{"a package that no lockfile has, there, whose lockfile is new", base, under(".github/x", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"), unpacked("node_modules/q", "1.0.0", "q"))),
				"drift, 2 added (files changed, in no lockfile): npm q, .github/x/node_modules/q: FILES(.github/x/node_modules/q)\n" +
					"changed, 2 added (same files as another copy of it): npm a 1.0.0, .github/x/node_modules/a: FILES(.github/x/node_modules/a)\n"},
			{"a package that no lockfile has, there, with a lockfile of npm's", base.with(under(".github/x", npms)), under(".github/x", unpacked("node_modules/q", "1.0.0", "q")),
				"drift, 2 added (files changed, in no lockfile): npm q, .github/x/node_modules/q: FILES(.github/x/node_modules/q)\n"},
			{"a package in what a build of such a project made", hidden, under(".github/x/.next/y", unpacked("node_modules/q", "1.0.0", "q")),
				"new, 2 added (new code): npm q, .github/x/.next/y/node_modules/q: FILES(.github/x/.next/y/node_modules/q)\n"},
			{"a part of a package in another folder", base, files{"dist/node_modules/a/package.json": base[a+"/package.json"]},
				"drift, 1 added (files changed, same version): npm a 1.0.0, dist/node_modules/a: dist/node_modules/a/package.json\n"},
			{"files right in the tree", base, files{"node_modules/x.js": "x", "node_modules/.yarn-integrity": "x", "node_modules/.cache/x.js": "x"},
				"drift, 1 added (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
					"new, 1 added (new code): npm .cache, node_modules/.cache: node_modules/.cache/x.js\n" +
					"new, 1 added (new code): npm .yarn-integrity, node_modules/.yarn-integrity: node_modules/.yarn-integrity\n"},
		}
	})
}

// TestJSNames: a package goes by the name that its folder has and the version that its package.json says, in the form that npm's registry gives it.
func TestJSNames(t *testing.T) {
	const a, s, alias, g = "node_modules/a", "node_modules/@s/a", "node_modules/my-a", "node_modules/g"
	const one, two = "0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b", "2c3d2c3d2c3d2c3d2c3d2c3d2c3d2c3d2c3d2c3d"
	eachTool(t, func(tool string, lock func(...string) files) []row {
		aliased := lock(myA(tool, "1.0.0", '1')).with(asA(alias, "1.0.0", "a"))
		fromGit := lock(gitG[tool](one)).with(unpacked(g, "1.0.0", "g"))
		byNPM := func(asks, has string) files { // the project asks for g from the first of these, and the entry has it from the second
			return files{"package-lock.json": npm(`"": {"name": "app", "dependencies": {"g": "git+https://`+asks+`"}}`, `"node_modules/g": {"version": "1.0.0", "resolved": "git+https://`+has+`"}`)}
		}
		const first, second1, elsewhere = "e.example/g.git#" + one, "e.example/g.git#" + two, "f.example/g.git#" + one
		const at = " => git+https://e.example/g.git#"
		was, is := "npm g 1.0.0"+at+one, " to 1.0.0"+at+two
		of, to := was, was // from npm's lockfile, and to it
		from, second := "npm a 1.0.0 => https://e.example/a.tgz", "anomaly (other source): npm a 1.0.0 to 1.0.0 => https://e.example/a.tgz, LOCK\n"
		if tool == "bun.lock" { // it has no version for one that isn't from the registry
			was, is = "npm g"+at+one, " to"+at+two
			of, to = "npm g 1.0.0"+at+one+" to"+at+one, was+" to 1.0.0"+at+one
			from, second = "npm a => https://e.example/a.tgz", "routine (no code changed): npm a => https://e.example/a.tgz, LOCK\n"
		}
		rows := []row{
			{"one with a scope", lock("@s/a 1.0.0 1").with(unpacked(s, "1.0.0", "a")), lock("@s/a 2.0.0 2").with(unpacked(s, "2.0.0", "a2")),
				"changed, 2 changed (new version, changed code): npm @s/a 1.0.0 to 2.0.0, node_modules/@s/a: FILES(node_modules/@s/a)\n"},
			{"one with a scope, and an edit", lock("@s/a 1.0.0 1").with(unpacked(s, "1.0.0", "a")), files{s + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm @s/a 1.0.0, node_modules/@s/a: node_modules/@s/a/index.js\n"},
			{"one with a scope, and what came in its archive", lock("@s/a 1.0.0 1").with(unpacked(s, "1.0.0", "a"), files{s + "/node_modules/z/index.js": "z"}), lock("@s/a 2.0.0 2").with(unpacked(s, "2.0.0", "a2"), files{s + "/node_modules/z/index.js": "z2"}),
				"changed, 3 changed (new version, changed code): npm @s/a 1.0.0 to 2.0.0, node_modules/@s/a: node_modules/@s/a/index.js node_modules/@s/a/node_modules/z/index.js node_modules/@s/a/package.json\n"},
			{"the same name with another scope", lock("@s/a 1.0.0 1", "a 1.0.0 2").with(unpacked(s, "1.0.0", "a")), unpacked("node_modules/@x/a", "1.0.0", "a"),
				"drift, 2 added (files changed, in no lockfile): npm @x/a, node_modules/@x/a: FILES(node_modules/@x/a)\n"},
			{"one that the project names", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"), files{"package.json": `{"dependencies": {"a": "1"}}`}), lock("a 2.0.0 2").with(unpacked(a, "2.0.0", "a2")),
				"changed, direct, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\n"},

			{"a version with a v and a build", lock(), lock("a 2.0.0 1").with(unpacked(a, " v2.0.0+x", "a")), "new, 2 added (new code): npm a 2.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"another build of the same version", lock("a 2.0.0 1").with(unpacked(a, "2.0.0+x", "a")), unpacked(a, "2.0.0+y", "edited"),
				"drift, 2 changed (files changed, same version): npm a 2.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"no version", lock(), lock("a 0.0.0 1").with(unpacked(a, "", "a")), "new, 2 added (new code): npm a 0.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"a version after one that is none", lock().with(unpacked(a, "banana", "a")), lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a1")),
				"changed, 2 changed (new version, changed code): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"a version that is no text", lock(), lock("a 0.0.0 1").with(files{a + "/package.json": `{"version": 1}`}), "new, 1 added (new code): npm a 0.0.0, node_modules/a: node_modules/a/package.json\n"},

			{"one from git, in another commit", fromGit, lock(gitG[tool](two)).with(unpacked(g, "1.0.0", "g2")),
				"anomaly, 1 changed (other source): " + was + is + ", node_modules/g: node_modules/g/index.js\n"},
			{"one from git, without a package.json", lock(), lock(gitG[tool](one)).with(files{g + "/index.js": "g"}),
				"drift, 1 added (files changed, in no lockfile): npm g, node_modules/g: node_modules/g/index.js\nanomaly (no hash): " + was + ", LOCK\n"},
			{"one from git, and an edit", fromGit, files{g + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): " + was + ", node_modules/g: node_modules/g/index.js\n"},
			{"one from git, and an edit that says another version", fromGit, unpacked(g, "3.0.0", "edited"),
				"drift, 2 changed (files changed, same version): " + was + ", node_modules/g: FILES(node_modules/g)\n"},
			{"one from git, from npm", byNPM(first, first).with(unpacked(g, "1.0.0", "g")), fromGit.with(files{"package-lock.json": gone}), "routine (same pins): npm LOCK, LOCK\n"},
			{"one from git, from npm, and an edit", byNPM(first, first).with(unpacked(g, "1.0.0", "g")), fromGit.with(files{"package-lock.json": gone, g + "/index.js": "edited"}),
				"drift, 1 changed (files changed, same version): " + of + ", node_modules/g: node_modules/g/index.js\n" + "routine (same pins): npm LOCK, LOCK\n"},
			{"one from git, to npm", fromGit, byNPM(first, first).with(files{tool: gone}), "routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"one from git, to npm, and an edit", fromGit, byNPM(first, first).with(files{tool: gone, g + "/index.js": "edited"}),
				"drift, 1 changed (files changed, same version): " + to + ", node_modules/g: node_modules/g/index.js\n" + "routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"one from git, to npm, in another commit", fromGit, byNPM(second1, second1).with(files{tool: gone, g + "/index.js": "g2"}),
				"anomaly, 1 changed (other source): " + was + " to 1.0.0" + at + two + ", node_modules/g: node_modules/g/index.js\nanomaly (no hash): npm g" + at + two + ", package-lock.json\n"},
			{"one from git, to npm, and the project asks for it elsewhere", fromGit, byNPM(elsewhere, first).with(files{tool: gone}),
				"anomaly (no hash): npm g => git+https://" + elsewhere + ", package-lock.json\n" + "routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"one from git, to npm, and an entry from elsewhere", fromGit, byNPM(first, elsewhere).with(files{tool: gone}),
				"anomaly (other source): " + was + " to 1.0.0 => git+https://" + elsewhere + ", package-lock.json\n"},
			{"one from git, to npm, and the project asks for it by another name", fromGit,
				files{tool: gone, "package-lock.json": strings.Replace(byNPM(first, first)["package-lock.json"], `{"g": `, `{"h": `, 1)},
				"anomaly (no hash): npm h" + at + one + ", package-lock.json\n" + "routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"one from git, to npm, and in another directory too", fromGit, byNPM(first, first).with(files{tool: gone, "sub/package-lock.json": byNPM(first, first)["package-lock.json"]}),
				"anomaly (no hash): npm g 1.0.0" + at + one + ", sub/package-lock.json\nanomaly (no hash): npm g" + at + one + ", sub/package-lock.json\n" +
					"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"one from git, and an edit, and npm's lockfile goes", fromGit.with(files{"package-lock.json": npm(`"node_modules/g": {"version": "1.0.0", "resolved": "git+https://e.example/g.git#` + one + `"}`)}), files{"package-lock.json": gone, g + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): " + of + ", node_modules/g: node_modules/g/index.js\n"},
			{"one from git, and an edit, and npm's lockfile with another commit goes", fromGit.with(files{"package-lock.json": npm(`"node_modules/g": {"version": "1.0.0", "resolved": "git+https://e.example/g.git#` + two + `"}`)}), files{"package-lock.json": gone, g + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): " + was + ", node_modules/g: node_modules/g/index.js\n"},
			{"a second source for the same version, and an edit", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a")), lock(otherA[tool], "a 1.0.0 1").with(files{a + "/index.js": "edited"}),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" + second},
			{"a new package with two sources", lock("b 1.0.0 2"), lock("a 1.0.0 1", otherA[tool], "b 1.0.0 2").with(unpacked(a, "1.0.0", "a")),
				"new, 2 added (new code): " + from + ", node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0, LOCK\n"},
		}
		rows = append(rows,
			row{"a name of the project's own", aliased, lock(myA(tool, "2.0.0", '2')).with(asA(alias, "2.0.0", "a2")),
				"changed, 2 changed (new version, changed code): npm my-a 1.0.0 => npm:a to 2.0.0 => npm:a, node_modules/my-a: FILES(node_modules/my-a)\n"},
			row{"a name of the project's own, and an edit", aliased, files{alias + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm my-a 1.0.0 => npm:a, node_modules/my-a: node_modules/my-a/index.js\n"})
		if tool != "pnpm-lock.yaml" { // that one has one hash for both
			rows = append(rows, row{"a new package, and another hash for its other name", aliased, lock(myA(tool, "1.0.0", '2'), "a 1.0.0 2").with(unpacked(a, "1.0.0", "x")),
				"drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nanomaly (same version, other hash): npm my-a 1.0.0 => npm:a, LOCK\n"})
		}
		if tool == "pnpm-lock.yaml" {
			node := func(version string, hash byte) files { // as in "pnpm add node@runtime:VERSION"
				return lock(fmt.Sprintf("\n  node@runtime:%[1]s:\n    hasBin: true\n    resolution:\n      type: variations\n      variants:\n        - resolution:\n            archive: tarball\n            bin: bin/node\n            integrity: sha256-%[2]s\n"+
					"            type: binary\n            url: https://nodejs.org/download/release/v%[1]s/node-v%[1]s-linux-x64.tar.gz\n          targets:\n            - cpu: x64\n              os: linux\n    version: %[1]s\n", version, digest(hash, 32))).with(unpacked("node_modules/node", version, "node "+version))
			}
			rows = append(rows, row{"a program that pnpm gets from another place", node("24.4.0", '1'), node("24.5.0", '2'),
				"changed, 2 changed (new version, changed code): npm node 24.4.0 => https://nodejs.org/download/release/v* to 24.5.0 => https://nodejs.org/download/release/v*, node_modules/node: FILES(node_modules/node)\n"})
		}
		return rows
	})
}

// TestJSCommands: a link in a .bin/ goes with the package that it leads to. Alone it is no sign if that package names this file for this command.
func TestJSCommands(t *testing.T) {
	const a, b, c = "node_modules/a", "node_modules/b", "node_modules/c"
	const odd = "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"
	bin := func(name, to string) files { return files{"node_modules/.bin/" + name: to} }
	eachTool(t, func(name string, lock func(...string) files) []row {
		first, second := "routine (removed): npm a 1.0.0, LOCK\n", "routine, 1 deleted (only links to it changed): npm a 1.0.0, node_modules/a\n"
		if name > "node_modules" {
			first, second = second, first
		}
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(b, "1.0.0", "b"), files{a + "/package.json": `{"name": "a", "version": "1.0.0", "bin": {"a": "./cli.js", "x": "cli.js"}}`, a + "/cli.js": "a", a + "/index.js": "a"})
		has, long := base.with(bin("a", link+"../a/cli.js")), strings.Repeat("x", 300)
		twice := base.with(withBin(a, "1.0.0", `{"a": "cli.js", "x/a": "index.js"}`)) // npm takes both for a, and the tools take one of them
		return []row{
			{"of an upgrade", has, lock("a 2.0.0 3", "b 1.0.0 2").with(withBin(a, "2.0.0", `{"a": "cli2.js", "a2": "index.js"}`), files{a + "/cli2.js": "a2", a + "/cli.js": gone}, bin("a", link+"../a/cli2.js"), bin("a2", link+"../a/index.js")),
				"changed, 2 added, 2 changed, 1 deleted (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/.bin/a node_modules/.bin/a2 node_modules/a/cli.js node_modules/a/cli2.js node_modules/a/package.json\n"},
			{"of an upgrade, and one that it doesn't name", has, lock("a 2.0.0 3", "b 1.0.0 2").with(withBin(a, "2.0.0", `"cli2.js"`), files{a + "/cli2.js": "a2", a + "/cli.js": gone}, bin("a", link+"../a/cli2.js"), bin("a2", link+"../a/index.js")),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a2\n" +
					"changed, 1 added, 2 changed, 1 deleted (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/.bin/a node_modules/a/cli.js node_modules/a/cli2.js node_modules/a/package.json\n"},
			{"of a new package", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(unpacked(c, "1.0.0", "c"), withBin(c, "1.0.0", `"index.js"`), bin("c", link+"../c/index.js")),
				"new, 3 added (new code): npm c 1.0.0, node_modules/c: node_modules/.bin/c FILES(node_modules/c)\n"},
			{"of an unchanged package", base, bin("a", link+"../a/cli.js"), "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"of an unchanged package, and it is gone", has, bin("a", gone), "routine, 1 deleted (only links to it changed): npm a 1.0.0, node_modules/a\n"},
			{"of an unchanged package whose pin is gone too", has, lock("b 1.0.0 2").with(bin("a", gone)), first + second},
			{"of a package that is gone", has, lock("b 1.0.0 2").with(bin("a", gone), files{a + "/package.json": gone, a + "/cli.js": gone, a + "/index.js": gone}), "routine, 4 deleted (removed): npm a 1.0.0, node_modules/a\n"},
			{"one that the package doesn't name", base, bin("ls", link+"../a/cli.js"), "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/ls\n"},
			{"another file than the package names", has, bin("a", link+"../a/index.js"), odd},
			{"the folder of the package", has, bin("a", link+"../a"), odd},
			{"a file of another package", has, bin("a", link+"../b/index.js"), odd},
			{"one that the package names and one that it doesn't", base, bin("a", link+"../a/cli.js").with(bin("ls", link+"../a/cli.js")),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/ls\nchanged, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"one that the package doesn't name, and another is gone", base.with(bin("x", link+"../a/cli.js")), bin("ls", link+"../a/cli.js").with(bin("x", gone)),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/ls\nroutine, 1 deleted (only links to it changed): npm a 1.0.0, node_modules/a\n"},
			{"one that the package names, and one that it doesn't is gone", base.with(bin("ls", link+"../a/cli.js")), bin("a", link+"../a/cli.js").with(bin("ls", gone)),
				"changed, 1 added, 1 deleted (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a node_modules/.bin/ls\n"},
			{"the folder of the package, for a command that it doesn't name", base, bin("q", link+"../a"), "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/q\n"},
			{"it goes over to a new package", has, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(unpacked(c, "1.0.0", "c"), withBin(c, "1.0.0", `{"a": "index.js"}`), bin("a", link+"../c/index.js")),
				"new, 2 added, 1 changed (new code): npm c 1.0.0, node_modules/c: node_modules/.bin/a FILES(node_modules/c)\n"},
			{"it goes over to an upgrade that doesn't name it", has, lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(b, "2.0.0", "b2"), bin("a", link+"../b/index.js")),
				odd + "changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"},
			{"a script by hand that runs an upgrade", has, lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(b, "2.0.0", "b2"), bin("a", run+"#!/bin/sh\nx\nbasedir=$(dirname \"$0\")\nexec node \"$basedir/../b/index.js\" \"$@\"\n")),
				odd + "changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"},
			{"a file that a tool keeps, with a package.json there", base, bin("a", link+"../.cache/x.js").with(withBin("node_modules/.cache", "1.0.0", `{"a": "x.js"}`), files{"node_modules/.cache/x.js": "x"}),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\nnew, 2 added (new code): npm .cache, node_modules/.cache: node_modules/.cache/package.json node_modules/.cache/x.js\n"},
			{"a file in its place", has, bin("a", run+"#!/bin/sh\n"), odd},
			{"a file of the project", has.with(files{"tool.js": "x"}), bin("a", link+"../../tool.js"), odd},
			{"an absolute link", has, bin("a", link+"/workspace/node_modules/a/cli.js"), odd},
			{"a longer way", has, bin("a", link+"../b/../a/cli.js"), odd},
			{"a link to nothing", has, bin("a", link+"../z/cli.js"), odd},
			{"a link to a name that is too long", has, bin("a", link+"../../"+long+"/cli.js"), odd},
			{"a script with a name that is too long", has, bin("a", run+"exec node \"$basedir/../../"+long+"/cli.js\" \"$@\"\n"), odd},
			{"a script with a variable in the way", has, bin("a", run+"#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec node \"$basedir/../../$X/cli.js\" \"$@\"\n"), odd},
			{"one of two files that the package names for it", twice, bin("a", link+"../a/cli.js"), "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"the other one of two files that the package names for it", twice, bin("a", link+"../a/index.js"), "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"a file that the package names with a / before it", base.with(withBin(a, "1.0.0", `{"a": "/cli.js"}`)), bin("a", link+"../a/cli.js"), "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"a link to nothing is gone", has.with(bin("old", link+"../old/x.js")), bin("old", gone), "routine, 1 deleted (removed): npm .bin, node_modules/.bin\n"},
			{"a file is gone", has.with(bin("old", run+"x")), bin("old", gone), "routine, 1 deleted (removed): npm .bin, node_modules/.bin\n"},
			{"a file is gone, and another one is new", has.with(bin("old", run+"x")), bin("old", gone).with(bin("new", run+"x")), "drift, 1 added, 1 deleted (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/new node_modules/.bin/old\n"},
			{"a link to nothing is gone, in an unchanged package", base.with(files{b + "/node_modules/.bin/z": link + "../../../z/index.js"}), files{b + "/node_modules/.bin/z": gone}, "routine, 1 deleted (removed): npm .bin, node_modules/b/node_modules/.bin\n"},
			{"a file below", has, bin("d/a", "x"), "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/d/a\n"},
			{"a link below, to a new package", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(unpacked(c, "1.0.0", "c"), bin("d/c", link+"../../c/index.js")),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/d/c\nnew, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"},
			{"a link in the place of all", base, files{"node_modules/.bin": link + "a"}, "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin\n"},
			{"of a package that a changed one needs", base, lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(b, "2.0.0", "b2"), files{b + "/node_modules/.bin/a": link + "../../../a/cli.js"}),
				"changed, 1 added, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: node_modules/b/index.js node_modules/b/node_modules/.bin/a node_modules/b/package.json\n"},
			{"of a package that one inside a changed one needs", base.with(unpacked(b+"/node_modules/z", "1.0.0", "z")), lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(b, "2.0.0", "b2"), files{b + "/node_modules/z/node_modules/.bin/a": link + "../../../../../a/cli.js"}),
				"changed, 1 added, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: node_modules/b/index.js node_modules/b/node_modules/z/node_modules/.bin/a node_modules/b/package.json\n"},
			{"of a package that an unchanged one needs", base, files{b + "/node_modules/.bin/a": link + "../../../a/cli.js"},
				"changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/b/node_modules/.bin/a\n"},
			{"of a package that came in the archive of an unchanged one", base.with(unpacked(b+"/node_modules/z", "1.0.0", "z"), withBin(b+"/node_modules/z", "1.0.0", `"index.js"`)), files{b + "/node_modules/.bin/z": link + "../z/index.js"},
				"changed, 1 added (only links to it changed): npm b 1.0.0, node_modules/b: node_modules/b/node_modules/.bin/z\n"},
			{"of nothing, in a package that is gone", base.with(files{b + "/node_modules/.bin/z": link + "../../../z/index.js"}), lock("a 1.0.0 1").with(unpacked(b, "", "").removed(), files{b + "/node_modules/.bin/z": gone}),
				"routine, 3 deleted (removed): npm b 1.0.0, node_modules/b\n"},
		}
	})
}

// TestJSLinks: a link in the place of a package leads to a folder of the project that has a package of that name, for one of a workspace. In a store it
// leads to an entry.
func TestJSLinks(t *testing.T) {
	const a, w, bin = "node_modules/a", "node_modules/w", "node_modules/.bin/"
	mine := func(at, name string) files { // a package of the project, with a command
		return files{at + "/package.json": fmt.Sprintf(`{"name": %q, "version": "1.0.0", "bin": {"w": "cli.js"}}`, name), at + "/cli.js": at}
	}
	eachTool(t, func(_ string, lock func(...string) files) []row {
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked("node_modules/b", "1.0.0", "b"), mine("packages/w", "w"), mine("packages/v", "v"), mine("old/w", "w"))
		has := base.with(files{w: link + "../packages/w"})
		const first = "new, 2 added (new code): npm w, node_modules/w: node_modules/.bin/w node_modules/w\n"
		odd := func(verb, name, at string) string {
			return "drift, 1 " + verb + " (files changed, in no lockfile): npm " + name + ", " + at + ": " + at + "\n"
		}
		oddW := odd("changed", "w", w)
		deep := has.with(files{"packages/w/package.json": `{"name": "w", "version": "1.0.0", "bin": {"w": "dist/cli.js"}}`, "packages/w/dist/cli.js": "w"})
		const alone = "changed, 1 added (only links to it changed): npm w, node_modules/w: node_modules/.bin/w\n"
		oddBin := "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/w\n"
		return []row{
			{"to the project", base, files{w: link + "../packages/w"}, "new, 1 added (new code): npm w, node_modules/w: node_modules/w\n"},
			{"to another folder of the project", has, files{w: link + "../old/w"}, "changed, 1 changed (only links to it changed): npm w, node_modules/w: node_modules/w\n"},
			{"to the project itself", base.with(files{"package.json": `{"name": "app"}`}), files{"node_modules/app": link + ".."}, "new, 1 added (new code): npm app, node_modules/app: node_modules/app\n"},
			{"one that is gone", has, files{w: gone}, "routine, 1 deleted (removed): npm w, node_modules/w\n"},
			{"to a package of the project with another name", has, files{w: link + "../packages/v"}, oddW},
			{"to a folder without a package.json", has, files{w: link + "../packages"}, oddW},
			{"to nothing", has, files{w: link + "../packages/z"}, oddW},
			{"to a name that is too long", has, files{w: link + "../" + strings.Repeat("x", 300)}, oddW},
			{"an absolute one", has, files{w: link + "/packages/w"}, oddW},
			{"an absolute one that starts with ..", has, files{w: link + "/../packages/w"}, oddW},
			{"one that leads out", has, files{w: link + "../../w"}, oddW},
			{"one that leads out, with the name of the project", base.with(files{"package.json": `{"name": "app"}`, "node_modules/app": link + ".."}), files{"packages/v/node_modules/app": link + "/app"},
				odd("added", "app", "packages/v/node_modules/app")},
			{"an absolute one that would lead to a package if it weren't", has.with(lock("a 1.0.0 1", "b 1.0.0 2", "w 1.0.0 3"), unpacked("node_modules/b/node_modules/w", "1.0.0", "w")), files{w: link + "/b/node_modules/w"}, oddW},
			{"on a longer way", has, files{w: link + "../packages/../packages/w"}, oddW},
			{"to another package", has, files{w: link + "a"}, oddW},
			{"to a package that a tool keeps", base.with(mine("node_modules/.cache/w", "w")), files{w: link + ".cache/w"}, odd("added", "w", w)},
			{"in the place of a package", base, files{a: link + "../packages/w", a + "/index.js": gone, a + "/package.json": gone},
				"drift, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a FILES(node_modules/a)\n"},
			{"in the place of a package whose pin is gone", base.with(mine("packages/a", "a")), lock("b 1.0.0 2").with(files{a: link + "../packages/a", a + "/index.js": gone, a + "/package.json": gone}),
				"drift, 1 added, 2 deleted (files changed, in no lockfile): npm a 1.0.0, node_modules/a: node_modules/a FILES(node_modules/a)\nroutine (removed): npm a 1.0.0, LOCK\n"},
			{"a package in the place of one", has, unpacked(w, "1.0.0", "x").with(files{w: gone}),
				"drift, 2 added, 1 deleted (files changed, in no lockfile): npm w, node_modules/w: node_modules/w FILES(node_modules/w)\n"},

			{"with its command", base, files{w: link + "../packages/w", bin + "w": link + "../w/cli.js"}, first},
			{"with its command, as yarn and pnpm write it", base, files{w: link + "../packages/w", bin + "w": link + "../../packages/w/cli.js"}, first},
			{"its command alone", has, files{bin + "w": link + "../../packages/w/cli.js"}, alone},
			{"its command for another package of the project", has, files{"packages/v/node_modules/.bin/w": link + "../../../w/cli.js"},
				"changed, 1 added (only links to it changed): npm w, node_modules/w: packages/v/node_modules/.bin/w\n"},
			{"its command for another package of a project in a folder", under("app", has), files{"app/packages/v/node_modules/.bin/w": link + "../../../w/cli.js"},
				"changed, 1 added (only links to it changed): npm w, app/node_modules/w: app/packages/v/node_modules/.bin/w\n"},
			{"its command in a folder", deep, files{bin + "w": link + "../../packages/w/dist/cli.js"}, alone},
			{"its command in a folder with another name", deep.with(files{"packages/w/dist/package.json": `{"name": "dist"}`}), files{bin + "w": link + "../w/dist/cli.js"}, alone},
			{"its command in a folder with another name, as yarn and pnpm write it", deep.with(files{"packages/w/dist/package.json": `{"name": "dist"}`}), files{bin + "w": link + "../../packages/w/dist/cli.js"}, oddBin}, // a limit
			{"the command of one to what a tool keeps, beside an upgrade", base.with(mine("node_modules/.cache/w", "w"), files{w: link + ".cache/w"}), lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked("node_modules/b", "2.0.0", "b2"), files{"node_modules/b/node_modules/.bin/w": link + "../../../.cache/w/cli.js"}),
				"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/b/node_modules/.bin: node_modules/b/node_modules/.bin/w\n" +
					"changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"},
			{"it and its command are gone", has.with(files{bin + "w": link + "../w/cli.js"}), files{w: gone, bin + "w": gone}, "routine, 2 deleted (removed): npm w, node_modules/w\n"},
			{"another file than its command", has, files{bin + "w": link + "../../packages/w/package.json"}, oddBin},
			{"the command of one that no link leads to", has, files{bin + "w": link + "../../packages/v/cli.js"}, oddBin},
			{"the command of another one with its name", has, files{bin + "w": link + "../../old/w/cli.js"}, oddBin},

			{"in the place of a scope", base.with(files{"packages/package.json": `{"name": "@s"}`}), files{"node_modules/@s": link + "../packages"}, odd("added", "@s", "node_modules/@s")},
			{"in the place of all commands", base.with(files{"packages/package.json": `{"name": ".bin"}`}), files{"node_modules/.bin": link + "../packages"}, odd("added", ".bin", "node_modules/.bin")},
			{"in the place of a node_modules/", base, files{"packages/w/node_modules": link + "../../node_modules"}, odd("added", "node_modules", "packages/w/node_modules")},
			{"in the place of a node_modules/, and it is gone", base.with(files{"packages/w/node_modules": link + "../../node_modules"}), files{"packages/w/node_modules": gone}, "routine, 1 deleted (removed): npm node_modules, packages/w/node_modules\n"},
			{"in the place of all packages", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"), mine("packages/a", "a")), files{"node_modules": link + "packages"}.with(unpacked(a, "1.0.0", "a").removed()),
				odd("added", "node_modules", "node_modules") + "routine, 2 deleted (removed): npm a 1.0.0, node_modules/a\n"},
		}
	})
}

// TestJSLocks: a project can have several of these lockfiles, or one of npm's beside them, and one can come, go or be broken.
func TestJSLocks(t *testing.T) {
	const a, b = "node_modules/a", "node_modules/b"
	edit := files{a + "/index.js": "edited"}
	eachTool(t, func(name string, lock func(...string) files) []row {
		other := jsTools[0]
		if other.lock == name {
			other = jsTools[1]
		}
		beside := func(pins ...string) files { return files{other.lock: other.write(pins...)} }
		npms := func(entries ...string) files { // the hash "1" of the others is 49 here
			return files{"package-lock.json": npm(entries...)}
		}
		in := under
		both := unpacked(a, "1.0.0", "a").with(unpacked(b, "1.0.0", "b"))
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(both)
		const bin = "node_modules/.bin/b"
		withB := base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50"), withBin(b, "1.0.0", `"index.js"`), files{bin: link + "../b/index.js"})
		upgrade := lock("a 2.0.0 3", "b 1.0.0 2").with(unpacked(a, "2.0.0", "a2"))
		upgraded := "changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\n"
		broken, noParse := files{name: base[name] + "\""}, "anomaly (doesn't parse): npm LOCK, LOCK\n"
		unknown := files{name: map[string]string{
			"yarn.lock":      "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
			"pnpm-lock.yaml": "lockfileVersion: '10.0'\n\npackages:\n\n  a@1.0.0: {}\n",
			"bun.lock":       "{\n  \"lockfileVersion\": 4,\n  \"packages\": {\n  }\n}\n",
		}[name]}
		app := in("app", both.with(files{"package.json": `{"dependencies": {"a": "1"}}`})) // it names none as direct: no lockfile is beside it
		two := unpacked(a, "2.0.0", "a2").with(unpacked(b, "1.0.0", "b"), unpacked(b+"/"+a, "1.0.0", "a"))
		moved := unpacked(a, "1.0.0", "a").with(unpacked(b+"/"+a, "2.0.0", "a2"))
		swapped := "changed, 2 changed (same files as another copy of it): npm a 2.0.0 to 1.0.0, node_modules/a: FILES(node_modules/a)\n" +
			"changed, 2 changed (same files as another copy of it): npm a 1.0.0 to 2.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"
		entry := func(at, more, resolved, integrity string) string {
			return fmt.Sprintf(`%q: {%s"version": "1.0.0", "resolved": %q, "integrity": %q}`, at, more, resolved, integrity)
		}
		const registry = "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
		sha512 := "sha512-" + digest('1', 64)
		npmsMyA, old := entry("node_modules/my-a", `"name": "a", `, registry, sha512), entry(a, "", registry, "sha1-"+digest('1', 20))
		mirror, elsewhere := entry(a, "", "https://e.example/a-1.0.0.tgz", sha512), entry(a, "", "https://e.example/a-1.0.0.tgz", "sha512-"+digest('9', 64))
		renamed := "routine (same pins): npm LOCK, LOCK\n"
		if name == "pnpm-lock.yaml" { // it has an entry for a itself
			renamed = "routine (no code changed): npm a 1.0.0, LOCK\n"
		}
		rows := []row{
			{"another tool's that has what an edit says", base, beside("a 9.9.9 7").with(unpacked(a, "9.9.9", "edited")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 9.9.9, OTHER\n"},
			{"npm's that has what an edit says", base, npms(a + " 9.9.9 7").with(unpacked(a, "9.9.9", "edited")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 9.9.9, package-lock.json\n"},
			{"an upgrade in two", base.with(beside("a 1.0.0 1", "b 1.0.0 2")), upgrade.with(beside("a 2.0.0 3", "b 1.0.0 2")), upgraded},
			{"an upgrade in one of two", base.with(beside("a 1.0.0 1", "b 1.0.0 2")), upgrade,
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"an upgrade beside an old one of npm's", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), upgrade,
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"an upgrade in two, with two hashes", base.with(beside("a 1.0.0 1", "b 1.0.0 2")), upgrade.with(beside("a 2.0.0 9", "b 1.0.0 2")),
				upgraded + "routine (no code changed): npm a 1.0.0 to 2.0.0, " + min(name, other.lock) + "\n"},
			{"an upgrade in npm's too", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), upgrade.with(npms(a+" 2.0.0 51", b+" 1.0.0 50")), upgraded},
			{"an upgrade in npm's too, to another version", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), upgrade.with(npms(a+" 1.5.0 52", b+" 1.0.0 50")),
				upgraded + "routine (no code changed): npm a 1.0.0 to 1.5.0, package-lock.json\n"},
			{"an upgrade in npm's too, without a hash", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), upgrade.with(npms(a+" 2.0.0 0", b+" 1.0.0 50")),
				"anomaly, 2 changed (no hash): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"another hash in npm's too, and an edit", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), lock("a 1.0.0 9", "b 1.0.0 2").with(npms(a+" 1.0.0 57", b+" 1.0.0 50"), edit),
				"anomaly, 1 changed (same version, other hash): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"a new package that both it and npm's had", base.with(lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3"), npms(a+" 1.0.0 49", b+" 1.0.0 50", "node_modules/c 1.0.0 51")), unpacked("node_modules/c", "1.0.0", "c"),
				"new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"},
			{"a package is gone, from npm's too", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), lock("a 1.0.0 1").with(npms(a+" 1.0.0 49"), unpacked(b, "1.0.0", "b").removed()),
				"routine, 2 deleted (removed): npm b 1.0.0, node_modules/b\n"},

			{"another hash in npm's, and the package is gone", withB, npms(a+" 1.0.0 49", b+" 1.0.0 57").with(unpacked(b, "", "").removed(), files{bin: gone}),
				"anomaly (same version, other hash): npm b 1.0.0, package-lock.json\nroutine, 3 deleted (removed): npm b 1.0.0, node_modules/b\n"},
			{"another hash in npm's, and its command is gone", withB, npms(a+" 1.0.0 49", b+" 1.0.0 57").with(files{bin: gone}),
				"anomaly (same version, other hash): npm b 1.0.0, package-lock.json\nroutine, 1 deleted (only links to it changed): npm b 1.0.0, node_modules/b\n"},
			{"an older version in npm's, and the package is gone", withB, npms(a+" 1.0.0 49", b+" 0.9.0 51").with(unpacked(b, "", "").removed(), files{bin: gone}),
				"anomaly (downgrade): npm b 1.0.0 to 0.9.0, package-lock.json\nroutine, 3 deleted (removed): npm b 1.0.0, node_modules/b\n"},

			{"another tool", base, files{name: gone}.with(beside("a 1.0.0 1", "b 1.0.0 2")),
				"routine (same pins): npm OTHER, OTHER\n"},
			{"another tool and an edit", base, files{name: gone}.with(beside("a 1.0.0 1", "b 1.0.0 2"), edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\nroutine (same pins): npm OTHER, OTHER\n"},
			{"another tool with a weaker hash", base, files{name: gone, other.lock: strings.Replace(other.write("a 1.0.0 1", "b 1.0.0 2"), sha512, "sha1-"+digest('1', 20), 1)},
				"anomaly (same version, other hash): npm a 1.0.0, OTHER\n"},
			{"another tool, beside one without a pin", files{"package-lock.json": npm()}.with(beside("a 1.0.0 1", "b 1.0.0 2"), both), files{other.lock: gone}.with(lock("a 1.0.0 1", "b 1.0.0 2")),
				"routine (same pins): npm LOCK, LOCK\n"},
			{"another tool, beside two", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(beside("a 2.0.0 3", "b 1.0.0 2"), unpacked(a, "2.0.0", "a2"), unpacked(b, "1.0.0", "b")), files{other.lock: gone}.with(lock("a 2.0.0 3", "b 1.0.0 2")),
				"routine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"another tool, and the one before had what the folder has now", base.with(beside("a 2.0.0 3", "b 1.0.0 2")), files{name: gone}.with(beside("a 1.0.0 9", "b 1.0.0 2"), edit),
				"anomaly, 1 changed (same version, other hash): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"another tool and an upgrade", base, files{name: gone}.with(beside("a 2.0.0 3", "b 1.0.0 2"), unpacked(a, "2.0.0", "a2")),
				upgraded},
			{"another tool and an older version", base, files{name: gone}.with(beside("a 0.9.0 3", "b 1.0.0 2"), unpacked(a, "0.9.0", "old")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},
			{"another tool's that is there, with another hash and an edit", base.with(beside("b 1.0.0 2")), files{name: gone}.with(beside("a 1.0.0 9", "b 1.0.0 2"), edit),
				"anomaly, 1 changed (same version, other hash): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"a new package that only npm's had", lock("b 1.0.0 2").with(npms(a + " 1.0.0 49")), lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(a, "1.0.0", "a")),
				"new, 2 added (new code): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"from npm", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(both), files{"package-lock.json": gone}.with(lock("a 1.0.0 1", "b 1.0.0 2"), edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\nroutine (same pins): npm LOCK, LOCK\n"},

			{"another tool, with two versions in other places", beside("a 2.0.0 1", "b 1.0.0 2", "a 1.0.0 3").with(two), files{other.lock: gone}.with(lock("a 2.0.0 1", "a 1.0.0 3", "b 1.0.0 2"), moved),
				swapped + "routine (same pins): npm LOCK, LOCK\n"},
			{"from npm, with two versions in other places", npms(a+" 2.0.0 49", b+" 1.0.0 50", b+"/"+a+" 1.0.0 51").with(two), files{"package-lock.json": gone}.with(lock("a 2.0.0 1", "b 1.0.0 2", "a 1.0.0 3"), moved),
				swapped + "routine (same pins): npm LOCK, LOCK\n"},
			{"from npm, with an upgrade", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(both), files{"package-lock.json": gone}.with(upgrade), upgraded},
			{"from npm, whose lockfile stays, with a link of its own", withB.with(files{name: gone}), lock("a 1.0.0 1", "b 1.0.0 2").with(files{a + "/node_modules/.bin/b": link + "../../../b/index.js"}),
				"changed, 1 added (only links to it changed): npm b 1.0.0, node_modules/b: node_modules/a/node_modules/.bin/b\nroutine (same pins): npm LOCK, LOCK\n"},
			{"a package that only the lockfile before had", base.with(unpacked(a, "1.0.0", "a").removed()), lock("b 1.0.0 2").with(unpacked(a, "1.0.0", "a")),
				"drift, 2 added (files changed, in no lockfile): npm a, node_modules/a: FILES(node_modules/a)\n" +
					"routine (removed): npm a 1.0.0, LOCK\n"},
			{"from npm, with an older version", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(both), files{"package-lock.json": gone}.with(lock("a 0.9.0 3", "b 1.0.0 2"), unpacked(a, "0.9.0", "old")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},
			{"from npm, with another hash", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(both), files{"package-lock.json": gone}.with(lock("a 1.0.0 9", "b 1.0.0 2")),
				"anomaly (same version, other hash): npm a 1.0.0, LOCK\n"},
			{"from npm, which had a weaker hash", files{"package-lock.json": npm(old, b+" 1.0.0 50")}.with(both), files{"package-lock.json": gone}.with(lock("a 1.0.0 1", "b 1.0.0 2")),
				"routine (same pins): npm LOCK, LOCK\n"},
			{"from npm, with another name for a", npms(npmsMyA).with(asA("node_modules/my-a", "1.0.0", "a")), files{"package-lock.json": gone}.with(lock(myA(name, "1.0.0", '1'))), renamed},
			{"from npm, without what another one asks for", npms(`"node_modules/c": {"version": "1.0.0", "integrity": "sha512-` + digest('3', 64) + `", "optionalDependencies": {"w": "https://e.example/w.tgz"}}`).with(unpacked("node_modules/c", "1.0.0", "c")), files{"package-lock.json": gone}.with(lock("c 1.0.0 3", "w 1.0.0 4")),
				"routine (no code changed): npm w 1.0.0, LOCK\n"},
			{"to npm", base, files{name: gone}.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")),
				"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, and an edit", base, files{name: gone}.with(npms(a+" 1.0.0 49", b+" 1.0.0 50"), edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\nroutine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, with two versions in other places", lock("a 2.0.0 1", "b 1.0.0 2", "a 1.0.0 3").with(two), files{name: gone}.with(npms(a+" 1.0.0 51", b+" 1.0.0 50", b+"/"+a+" 2.0.0 49"), moved),
				swapped + "routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, with an upgrade", base, files{name: gone}.with(npms(a+" 2.0.0 51", b+" 1.0.0 50"), unpacked(a, "2.0.0", "a2")), upgraded},
			{"to npm, with an upgrade in the lockfile alone", base, files{name: gone}.with(npms(a+" 2.0.0 51", b+" 1.0.0 50")),
				"routine (no code changed): npm a 1.0.0 to 2.0.0, package-lock.json\n"},
			{"to npm, with an older version", base, files{name: gone}.with(npms(a+" 0.9.0 51", b+" 1.0.0 50"), unpacked(a, "0.9.0", "old")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n"},
			{"to npm, with another hash", base, files{name: gone}.with(npms(a+" 1.0.0 57", b+" 1.0.0 50")),
				"anomaly (same version, other hash): npm a 1.0.0, package-lock.json\n"},
			{"to npm, with another source for the same hash", base, files{name: gone}.with(npms(mirror, b+" 1.0.0 50")),
				"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, with another source", base, files{name: gone}.with(npms(elsewhere, b+" 1.0.0 50")),
				"anomaly (other source): npm a 1.0.0 to 1.0.0 => https://e.example/a-1.0.0.tgz, package-lock.json\n"},
			{"to npm, with another name for a", lock(myA(name, "1.0.0", '1')).with(asA("node_modules/my-a", "1.0.0", "a")), files{name: gone}.with(npms(npmsMyA)),
				"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, with another name for a, and an upgrade", lock(myA(name, "1.0.0", '1')).with(asA("node_modules/my-a", "1.0.0", "a")), files{name: gone}.with(npms(strings.NewReplacer("1.0.0", "2.0.0", digest('1', 64), digest('3', 64)).Replace(npmsMyA)), asA("node_modules/my-a", "2.0.0", "a2")),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/my-a: FILES(node_modules/my-a)\n"},
			{"to npm, with another name for a, and an upgrade in the lockfile alone", lock(myA(name, "1.0.0", '1')).with(asA("node_modules/my-a", "1.0.0", "a")), files{name: gone}.with(npms(strings.NewReplacer("1.0.0", "2.0.0", digest('1', 64), digest('3', 64)).Replace(npmsMyA))),
				"routine (no code changed): npm a 1.0.0 to 2.0.0, package-lock.json\n"},

			{"a third tool, with another hash than the one in use", npms(a+" 0.9.0 51", b+" 1.0.0 50").with(beside("a 1.0.0 1", "b 1.0.0 2"), both), lock("a 1.0.0 9", "b 1.0.0 2").with(files{"package-lock.json": gone, other.lock: gone}, edit),
				"anomaly, 1 changed (same version, other hash): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},

			{"a broken one", base, broken,
				noParse},
			{"a broken one and an edit", base, broken.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" + noParse},
			{"a broken one and an upgrade", base, broken.with(unpacked(a, "2.0.0", "a2")),
				"drift, 2 changed (files changed, in no lockfile): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n" + noParse},
			{"one that was broken", base.with(broken), base.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, LOCK\nroutine (no code changed): npm b 1.0.0, LOCK\n"},
			{"one of an unknown version", base, unknown,
				"anomaly (unknown lockfile version): npm LOCK, LOCK\n"},
			{"one that had an unknown version", unknown.with(both), files{name: unknown[name] + "\n"},
				"changed (no reader for it yet): npm LOCK, LOCK\n"},
			{"one that had an unknown version, and an edit", unknown.with(both), files{name: unknown[name] + "\n"}.with(edit),
				"drift, 1 changed (files changed, in no lockfile): npm a, node_modules/a: node_modules/a/index.js\nchanged (no reader for it yet): npm LOCK, LOCK\n"},
			{"a new package beside one of an unknown version", unknown.with(both), unpacked("node_modules/c", "1.0.0", "c"),
				"new, 2 added (new code): npm c, node_modules/c: FILES(node_modules/c)\n"},
			{"one that is gone", base, files{name: gone},
				""},
			{"one that is gone, and an edit", base, files{name: gone}.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"a first one", both, lock("a 1.0.0 1", "b 1.0.0 2").with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, LOCK\nroutine (no code changed): npm b 1.0.0, LOCK\n"},
			{"a first one without a pin", both, lock(),
				"routine (same pins): npm LOCK, LOCK\n"},

			{"in the directory above", lock("a 1.0.0 1", "b 1.0.0 2").with(app), lock("a 2.0.0 3", "b 1.0.0 2").with(in("app", unpacked(a, "2.0.0", "a2"))),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"in the directory above, and an edit", lock("a 1.0.0 1", "b 1.0.0 2").with(app), in("app", edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: app/node_modules/a/index.js\n"},
			{"a new one nearer than the one that has it", lock("a 1.0.0 1", "b 1.0.0 2").with(app), in("app", lock("a 9.9.9 7").with(unpacked(a, "9.9.9", "edited"))),
				"drift, direct, 2 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: FILES(app/node_modules/a)\nroutine, direct (no code changed): npm a 9.9.9, app/LOCK\n"},
			{"a new one nearer than npm's that has it", npms("app/"+a+" 1.0.0 49", "app/"+b+" 1.0.0 50").with(app), in("app", lock("a 9.9.9 7").with(unpacked(a, "9.9.9", "edited"))),
				"drift, direct, 2 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: FILES(app/node_modules/a)\nroutine, direct (no code changed): npm a 9.9.9, app/LOCK\n"},
			{"a new one nearer than the one that had it, with an older version", lock("a 1.0.0 1", "b 1.0.0 2").with(app), lock("b 1.0.0 2").with(in("app", lock("a 0.9.0 7").with(unpacked(a, "0.9.0", "old")))),
				"anomaly, direct, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, app/node_modules/a: FILES(app/node_modules/a)\n" +
					"routine (removed): npm a 1.0.0, LOCK\n"},
			{"an upgrade of what one above has too", in("app", base).with(lock("a 1.0.0 1")), in("app", upgrade),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"an upgrade of what one above has too, in that one", in("app", base).with(lock("a 1.0.0 1")), lock("a 2.0.0 3").with(in("app", unpacked(a, "2.0.0", "a2"))),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: FILES(app/node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"npm's in a directory below it", base.with(in("app", npms(a+" 1.0.0 49").with(both))), in("app", npms(a+" 2.0.0 51").with(unpacked(a, "2.0.0", "a2"))),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"npm's in a directory below it, and an edit", base.with(in("app", npms(a+" 1.0.0 49").with(both))), in("app", edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: app/node_modules/a/index.js\n"},
			{"npm's in the directory above", in("app", base).with(npms(a+" 1.0.0 49"), unpacked(a, "1.0.0", "a")), in("app", upgrade),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"none above", in("app", base).with(in("lib", both)), in("lib", edit),
				"drift, 1 changed (files changed, in no lockfile): npm a, lib/node_modules/a: lib/node_modules/a/index.js\n"},
			{"a first requirements.txt beside it, with a package of the same name", base, files{"requirements.txt": "a==0.9.0\n"},
				"changed, direct (the file has no hashes): python a 0.9.0, requirements.txt\n"},
			{"a first go.mod beside it", base, files{"go.mod": gomod("require example.com/x v1.0.0")},
				"anomaly (no hash): go example.com/x v1.0.0, go.mod\n"},
		}
		if name == "yarn.lock" {
			rows = append(rows, row{"from npm, with another name for one from another source", npms(entry("node_modules/my-a", `"name": "a", `, "https://e.example/a.tgz", sha512)), files{"package-lock.json": gone}.with(lock("\n\"my-a@https://e.example/a.tgz\":\n  version \"1.0.0\"\n  resolved \"https://e.example/a.tgz\"\n  integrity " + sha512 + "\n")),
				"routine (removed): npm a 1.0.0 => https://e.example/a.tgz, package-lock.json\nroutine (same pins): npm LOCK, LOCK\n"})

			// it has no entry for what is a package of the project, only what asks for it
			project := files{"packages/w/package.json": `{"name": "w", "version": "2.0.0"}`, "node_modules/w": link + "../packages/w"}
			c, d := asksForW("c", "1.0.0", '3', "^2.0.0"), asksForW("d", "1.0.0", '4', "^1.0.0")
			w := func(version, hash string) string {
				return fmt.Sprintf("\nw@^1.0.0:\n  version %[1]q\n  resolved \"https://registry.yarnpkg.com/w/-/w-%[1]s.tgz\"\n  integrity sha512-%[2]s\n", version, digest(hash[0], 64))
			}
			const dw = "node_modules/d/node_modules/w"
			has := lock(c, d, w("1.0.0", "5")).with(project, unpacked("node_modules/c", "1.0.0", "c"), unpacked("node_modules/d", "1.0.0", "d"), unpacked(dw, "1.0.0", "w"))
			rows = append(rows,
				row{"a new package that needs one of the project's", lock().with(project), lock(c).with(unpacked("node_modules/c", "1.0.0", "c")),
					"new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\nroutine (no code changed): npm w => ^2.0.0 for c, LOCK\n"},
				row{"a new package that needs one of the project's, and no install", lock().with(files{"packages/w/package.json": project["packages/w/package.json"]}), lock(c),
					"anomaly (no hash): npm w => ^2.0.0 for c, LOCK\nroutine (no code changed): npm c 1.0.0, LOCK\n"},
				row{"a new package that needs what no list has", lock(), lock(c).with(unpacked("node_modules/c", "1.0.0", "c"), unpacked("node_modules/w", "2.0.0", "w")),
					"drift, 2 added (files changed, in no lockfile): npm w, node_modules/w: FILES(node_modules/w)\nanomaly (no hash): npm w => ^2.0.0 for c, LOCK\nnew, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"},
				row{"an upgrade of another one with the name of one of the project's", has, lock(c, d, w("1.1.0", "6")).with(unpacked(dw, "1.1.0", "w11")),
					"changed, 2 changed (new version, changed code): npm w 1.0.0 to 1.1.0, node_modules/d/node_modules/w: FILES(node_modules/d/node_modules/w)\n"})
		}
		if name == "bun.lock" {
			bundled := func(version string) string {
				return fmt.Sprintf("    \"a/z\": [\"z@%s\", \"\", { \"bundled\": true }, \"sha512-%s\"],\n\n", version, digest('5', 64))
			}
			rows = append(rows,
				row{"a pin of one that came in an archive", base, lock("a 1.0.0 1", "b 1.0.0 2", bundled("1.0.0")), "changed (bundled, no code changed): npm z 1.0.0 => bundled, LOCK\n"},
				row{"from npm, with one that came in an archive, by another name", npms(a+" 1.0.0 49", b+" 1.0.0 50", `"node_modules/a/node_modules/my-z": {"name": "z", "version": "1.0.0", "inBundle": true}`),
					files{"package-lock.json": gone}.with(lock("a 1.0.0 1", "b 1.0.0 2", strings.Replace(bundled("1.0.0"), "a/z", "a/my-z", 1))),
					"routine (same pins): npm LOCK, LOCK\nroutine (removed): npm a 1.0.0, package-lock.json\nroutine (removed): npm b 1.0.0, package-lock.json\nroutine (removed): npm z 1.0.0 => bundled, package-lock.json\n"},
				row{"one that didn't come in an archive, whatever it says", base, lock("a 1.0.0 1", "b 1.0.0 2", "    \"c\": [\"c@1.0.0\", \"https://e.example/c-1.0.0.tgz\", { \"bundled\": true }, \"\"],\n\n").with(unpacked("node_modules/c", "1.0.0", "c")),
					"anomaly, 2 added (no hash): npm c 1.0.0 => https://e.example/c-1.0.0.tgz, node_modules/c: FILES(node_modules/c)\n"},
				row{"an older one", base.with(lock("a 1.0.0 1", "b 1.0.0 2", bundled("1.0.0"))), lock("a 1.0.0 1", "b 1.0.0 2", bundled("0.9.0")), "anomaly (downgrade): npm z 1.0.0 => bundled to 0.9.0 => bundled, LOCK\n"})
		}
		for i := range rows {
			rows[i].want = strings.ReplaceAll(rows[i].want, "OTHER", other.lock)
		}
		return rows
	})
}

// TestPnpmsOwnPins: with a packageManager in the package.json, pnpm-lock.yaml starts with a document on pnpm itself. pnpm gets and runs what that one pins.
func TestPnpmsOwnPins(t *testing.T) {
	own := func(version string, hash byte) string {
		return fmt.Sprintf("---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n    packageManagerDependencies:\n      pnpm:\n        specifier: %[1]s\n        version: %[1]s\n\npackages:\n\n"+
			"  pnpm@%[1]s:\n    resolution: {integrity: sha512-%[2]s}\n\nsnapshots:\n\n  pnpm@%[1]s: {}\n\n---\n", version, digest(hash, 64))
	}
	const a = "node_modules/a"
	with := func(own string, pins ...string) files { return files{"pnpm-lock.yaml": own + pnpmLock(pins...)} }
	base := with(own("12.0.0", '8'), "a 1.0.0 1").with(unpacked(a, "1.0.0", "a"))
	for _, r := range []row{
		{"a newer pnpm", base, with(own("12.1.0", '9'), "a 1.0.0 1"), "routine (no code changed): npm pnpm 12.0.0 to 12.1.0, pnpm-lock.yaml\n"},
		{"an older pnpm", base, with(own("11.0.0", '9'), "a 1.0.0 1"), "anomaly (downgrade): npm pnpm 12.0.0 to 11.0.0, pnpm-lock.yaml\n"},
		{"another hash of pnpm", base, with(own("12.0.0", '9'), "a 1.0.0 1"), "anomaly (same version, other hash): npm pnpm 12.0.0, pnpm-lock.yaml\n"},
		{"a first one", with("", "a 1.0.0 1").with(unpacked(a, "1.0.0", "a")), with(own("12.0.0", '8'), "a 1.0.0 1"), "routine (no code changed): npm pnpm 12.0.0, pnpm-lock.yaml\n"},
		{"it is gone", base, with("", "a 1.0.0 1"), "routine (removed): npm pnpm 12.0.0, pnpm-lock.yaml\n"},
		{"an upgrade beside it", base, with(own("12.1.0", '9'), "a 2.0.0 2").with(unpacked(a, "2.0.0", "a2")),
			"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/package.json\nroutine (no code changed): npm pnpm 12.0.0 to 12.1.0, pnpm-lock.yaml\n"},
	} {
		r.check(t, "")
	}
}

// TestJSLimits: what the report can't read or compare any more counts as an edit.
func TestJSLimits(t *testing.T) {
	const a, b, bin = "node_modules/a", "node_modules/b", "node_modules/.bin/"
	const drift = "drift, 2 changed (files changed, in no lockfile): npm "
	base := files{"yarn.lock": yarnLock("a 1.0.0 1", "b 1.0.0 2")}.with(unpacked(a, "1.0.0", "a"), unpacked(b, "1.0.0", "b"))
	upgrade := files{"yarn.lock": yarnLock("a 2.0.0 3", "b 2.0.0 4")}.with(unpacked(a, "2.0.0", "a2"), unpacked(b, "2.0.0", "b2"))
	const first, second = "changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\n", "changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: FILES(node_modules/b)\n"
	size := func(rel string, w files) int64 { return int64(len(w[rel])) + 1024 }
	each := size(a+"/package.json", base) // all four have the same size

	check := func(name string, limit *int64, to int64, r row) {
		defer func(n int64) { *limit = n }(*limit)
		*limit = to
		r.name, r.want = name, inFull(r.want, "yarn.lock")
		r.check(t, "")
	}
	check("all are read", &maxManifests, 4*each, row{"", base, upgrade, first + second})
	const lost = "routine (no code changed): npm b 1.0.0 to 2.0.0, LOCK\n"
	check("all but one", &maxManifests, 4*each-1, row{"", base, upgrade, drift + "b 1.0.0, node_modules/b: FILES(node_modules/b)\n" + first + lost})
	check("only the first two", &maxManifests, 2*each, row{"", base, upgrade, drift + "b, node_modules/b: FILES(node_modules/b)\n" + first + lost})
	check("none", &maxManifests, 0, row{"", base, upgrade, drift + "a, node_modules/a: FILES(node_modules/a)\n" + drift + "b, node_modules/b: FILES(node_modules/b)\n" +
		"routine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\nroutine (no code changed): npm b 1.0.0 to 2.0.0, LOCK\n"})
	for _, many := range []struct {
		name, text string
		each       int64
	}{
		{"many commands", `"bin": {"1": "x", "2": "x", "3": "x", "4": "x"}`, 128},
		{"one that needs many", `"dependencies": {"1": "x", "2": "x", "3": "x", "4": "x"}`, 32},
		{"one with many in its archive", `"bundledDependencies": ["1", "2", "3", "4"]`, 32},
	} {
		text := files{a + "/package.json": `{"version": "2.0.0", ` + many.text + `}`}
		check(many.name, &maxManifests, 3*each+size(a+"/package.json", text)+4*many.each-1, row{"", base, upgrade.with(text), drift + "b 1.0.0, node_modules/b: FILES(node_modules/b)\n" + first + lost})
	}

	inside := base.with(unpacked(b+"/node_modules/a", "1.0.0", "a"))
	check("an edit inside a package with an upgrade", &maxManifests, 2*each, row{"", inside, files{"yarn.lock": yarnLock("a 1.0.0 1", "b 2.0.0 4")}.with(unpacked(b, "2.0.0", "b2"), files{b + "/node_modules/a/index.js": "edited"}),
		"drift, 1 changed (files changed, in no lockfile): npm a, node_modules/b/node_modules/a: node_modules/b/node_modules/a/index.js\n" + second})

	brings := inside.with(files{b + "/package.json": `{"name": "b", "version": "1.0.0", "bundleDependencies": ["a"]}`})
	newer := files{"yarn.lock": yarnLock("a 1.0.0 1", "b 2.0.0 4"), b + "/package.json": `{"name": "b", "version": "2.0.0", "bundleDependencies": ["a"]}`, b + "/node_modules/a/index.js": "a, too"}
	check("what an upgrade brings in its archive", &maxManifests, maxManifests, row{"", brings, newer,
		"changed, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: node_modules/b/node_modules/a/index.js node_modules/b/package.json\n"})

	z := b + "/node_modules/z"
	small, large := unpacked(z, "1.0.0", "z"), files{z + "/package.json": `{"x": "` + strings.Repeat("x", maxManifest) + `"}`}
	newB := files{"yarn.lock": yarnLock("a 1.0.0 1", "b 2.0.0 4")}.with(unpacked(b, "2.0.0", "b2"))
	const own = "drift, 1 changed (files changed, in no lockfile): npm z, node_modules/b/node_modules/z: node_modules/b/node_modules/z/package.json\n"
	check("one that is too large, inside a package with an upgrade", &maxManifests, maxManifests, row{"", base.with(small), newB.with(large), own + second})
	check("one that was too large, inside a package with an upgrade", &maxManifests, maxManifests, row{"", base.with(small, large), newB.with(files{z + "/package.json": small[z+"/package.json"]}), own + second})

	copied := files{b + "/node_modules/a/index.js": base[a+"/index.js"], b + "/node_modules/a/package.json": base[a+"/package.json"]}
	both := 2 * (1024 + size(a+"/package.json", base) + size(a+"/index.js", base)) // 1,024 for each entry, also for the folder
	check("a copy", &maxCopied, both, row{"", base, copied, "changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"})
	check("a large copy", &maxCopied, both-1, row{"", base, copied, "drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"})
	fresh := files{"yarn.lock": yarnLock("b 1.0.0 2")}.with(files{a + "/index.js": base[a+"/index.js"], a + "/package.json": base[a+"/package.json"]}, unpacked(b, "1.0.0", "b"))
	check("a large copy for a new pin", &maxCopied, both-1, row{"", fresh, copied.with(files{"yarn.lock": base["yarn.lock"]}), "new, 2 added (new code): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"})

	const c, x = "node_modules/c", "app/node_modules/a"
	huge := files{a + "/package.json": `{"version": "1.0.0", "x": "` + strings.Repeat("x", maxManifest) + `"}`}
	check("a copy of one whose package.json is too large", &maxManifests, maxManifests, row{"", base.with(huge), copied, "drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"})
	withC := base.with(huge, files{"yarn.lock": yarnLock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3")})
	const newC = "new, 2 added (new code): npm c 1.0.0, node_modules/c: FILES(node_modules/c)\n"
	check("another package beside such a copy", &maxManifests, maxManifests, row{"", withC, copied.with(unpacked(c, "1.0.0", "c")), "drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n" + newC})
	check("another package that gets the name of such a one", &maxManifests, maxManifests, row{"", withC, unpacked(c, "1.0.0", "c").with(files{"yarn.lock": withC["yarn.lock"] + "\n\"a@npm:c@1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/c/-/c-1.0.0.tgz\"\n  integrity sha512-" + digest('3', 64) + "\n"}), "anomaly (other source): npm a 1.0.0 to 1.0.0 => npm:c, LOCK\n" + newC})
	check("a copy of another one than such a one", &maxManifests, maxManifests, row{"", fresh.with(huge, unpacked(x, "1.0.0", "x")), copied.with(files{"yarn.lock": base["yarn.lock"]}), "drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"})

	many := base
	for i := range maxCopies + 1 {
		many = many.with(unpacked(fmt.Sprintf("node_modules/b/node_modules/x%d/node_modules/a", i), "1.0.0", fmt.Sprint("copy ", i)))
	}
	delete(many, a+"/index.js")
	delete(many, a+"/package.json")
	const more = "2 added (%s): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"
	check("the last of many copies", &maxCopied, maxCopied, row{"", many, unpacked(a, "1.0.0", fmt.Sprint("copy ", maxCopies-1)), "changed, " + fmt.Sprintf(more, "same files as another copy of it")})
	check("the last of many copies that two lockfiles have", &maxCopied, maxCopied, row{"", many.with(files{"bun.lock": bunLock("a 1.0.0 1", "b 1.0.0 2")}), unpacked(a, "1.0.0", fmt.Sprint("copy ", maxCopies-1)), "changed, " + fmt.Sprintf(more, "same files as another copy of it")})
	check("one copy more", &maxCopied, maxCopied, row{"", many, unpacked(a, "1.0.0", fmt.Sprint("copy ", maxCopies)), "drift, " + fmt.Sprintf(more, "files changed, same version")})

	long := func(n int) files {
		return files{a + "/package.json": `{"version": "2.0.0", "x": "` + strings.Repeat("x", n-len(`{"version": "2.0.0", "x": ""}`)) + `"}`}
	}
	check("a large package.json", &maxManifests, maxManifests, row{"", base, upgrade.with(long(maxManifest)), first + second})
	check("a package.json that is too large", &maxManifests, maxManifests, row{"", base, upgrade.with(long(maxManifest + 1)), drift + "a 1.0.0, node_modules/a: FILES(node_modules/a)\n" + second + "routine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"})

	chain := func(n int) files { // a link in the place of a package, by way of n others
		w := files{}
		for i := range n {
			w[fmt.Sprintf("node_modules/x%d/node_modules/a", i)] = link + fmt.Sprintf("../../x%d/node_modules/a", i+1)
		}
		w[fmt.Sprintf("node_modules/x%d/node_modules/a", n-1)] = link + "../../a"
		return w
	}
	through := files{b + "/node_modules/a": link + "../../x0/node_modules/a"}
	check("a link by way of three others", &maxCopied, maxCopied, row{"", base.with(chain(3)), through, "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/b/node_modules/a\n"})
	check("a link by way of four others", &maxCopied, maxCopied, row{"", base.with(chain(4)), through, "drift, 1 added (files changed, in no lockfile): npm a, node_modules/b/node_modules/a: node_modules/b/node_modules/a\n"})
}

// TestStores: bun and pnpm can keep each version of each package in a folder of its own, and link them. The entry of a package that others depend on has
// links to those of what it needs.
func TestStores(t *testing.T) {
	for _, tool := range []struct {
		lock, store string
		write       func(...string) string
		other       string // that c needs a as other, which gets this version of a
	}{
		{"pnpm-lock.yaml", "node_modules/.pnpm/", pnpmLock, "\nsnapshots:\n\n  c@1.0.0:\n    dependencies:\n      other: a@VERSION\n"},
		{"bun.lock", "node_modules/.bun/", bunLock, "    \"other\": [\"a@VERSION\", \"\", {}, \"sha512-" + digest('7', 64) + "\"],\n\n"},
	} {
		other := func(version string) string { return strings.ReplaceAll(tool.other, "VERSION", version) }
		lock := func(pins ...string) files { return files{tool.lock: tool.write(pins...)} }
		in := func(entry string) string { // the folder of the package in an entry
			name := entry[:strings.LastIndex(strings.SplitN(entry, "_", 2)[0], "@")]
			return tool.store + entry + "/node_modules/" + strings.Replace(name, "+", "/", 1)
		}
		pack := func(entry, text string) files {
			version := entry[strings.LastIndex(strings.SplitN(entry, "_", 2)[0], "@")+1:]
			version, _, _ = strings.Cut(version, "_")
			return unpacked(in(entry), version, text)
		}
		ties := func(at, to string) files { return files{at: link + to} }
		direct := func(name, entry string) files {
			return ties("node_modules/"+name, strings.Repeat("../", strings.Count(name, "/"))+strings.TrimPrefix(in(entry), "node_modules/"))
		}
		needs := func(entry, name, of string) files {
			return ties(tool.store+entry+"/node_modules/"+name, "../../"+strings.TrimPrefix(in(of), tool.store))
		}

		// the project has b, and b needs a
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(files{"package.json": `{"dependencies": {"b": "1"}}`}, pack("a@1.0.0", "a"), pack("b@1.0.0", "b"), needs("b@1.0.0", "a", "a@1.0.0"), direct("b", "b@1.0.0"), ties(tool.store+"node_modules/a", "../a@1.0.0/node_modules/a"))
		two := base.with(lock("a 1.0.0 1", "a 2.0.0 3", "b 1.0.0 2"), pack("a@2.0.0", "a2"))
		first := lock("a 1.0.0 1", "b 1.0.0 2").with(files{"package.json": base["package.json"]}) // nothing is installed yet
		npms := files{"package.json": `{"dependencies": {"a": "1", "b": "1"}}`, "package-lock.json": npm("node_modules/a 1.0.0 49", "node_modules/b 1.0.0 50")}.with(unpacked("node_modules/a", "1.0.0", "a"), unpacked("node_modules/b", "1.0.0", "b"))
		fromNPM := npms.removed().with(base, files{"package.json": npms["package.json"]})
		one := func(at, version, text string) files { // a b with a z in its archive
			return unpacked(at+"/node_modules/z", "1.0.0", "z").with(files{at + "/index.js": text, at + "/package.json": fmt.Sprintf(`{"name": "b", "version": %q, "bundleDependencies": ["z"]}`, version)})
		}
		brought := one("node_modules/b", "1.0.0", "b").with(files{"package-lock.json": npm("node_modules/b 1.0.0 50", `"node_modules/b/node_modules/z": {"version": "1.0.0", "inBundle": true}`)})
		const (
			kept = "npm b 1.0.0, STORE/b@1.0.0/node_modules/b: STORE/b@1.0.0/node_modules/b/index.js FILES(STORE/b@1.0.0/node_modules/b/node_modules/z) STORE/b@1.0.0/node_modules/b/package.json\n"
			went = "routine, 2 deleted (removed): npm b 1.0.0, node_modules/b\nroutine, 2 deleted (removed): npm z 1.0.0 => bundled, node_modules/b/node_modules/z\n"
		)
		fromOne := brought.removed().with(lock("b 2.0.0 3"), one(in("b@1.0.0"), "1.0.0", "b"), one(in("b@2.0.0"), "2.0.0", "b2"), direct("b", "b@2.0.0"))
		upgrade := lock("a 2.0.0 3", "b 1.0.0 2").with(pack("a@2.0.0", "a2"), needs("b@1.0.0", "a", "a@2.0.0"), ties(tool.store+"node_modules/a", "../a@2.0.0/node_modules/a"))
		t.Run(tool.lock, func(t *testing.T) {
			check := func(rows ...row) {
				for _, r := range rows {
					r.want = inFull(strings.ReplaceAll(r.want, "STORE/", tool.store), tool.lock)
					r.check(t, "")
				}
			}
			check([]row{
				{"nothing changed", base, files{}, ""},
				{"an upgrade of what a package needs", base, upgrade,
					"changed, 2 added, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"},
				{"the old version is gone too", base, upgrade.with(pack("a@1.0.0", "a").removed()),
					"changed, 2 added, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"routine, 2 deleted (removed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a\n"},
				{"an upgrade of what the project has", base, lock("a 1.0.0 1", "b 2.0.0 3").with(pack("b@2.0.0", "b2"), needs("b@2.0.0", "a", "a@1.0.0"), direct("b", "b@2.0.0"), pack("b@1.0.0", "b").removed(), needs("b@1.0.0", "a", "a@1.0.0").removed()),
					"changed, direct, 3 added, 1 changed (new version, changed code): npm b 1.0.0 to 2.0.0, STORE/b@2.0.0/node_modules/b: STORE/b@2.0.0/node_modules/a FILES(STORE/b@2.0.0/node_modules/b) node_modules/b\n" +
						"routine, 3 deleted (removed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},
				{"a new package that needs one that is there", base, lock("a 1.0.0 1", "b 1.0.0 2", "@s/c 1.0.0 3").with(pack("@s+c@1.0.0", "c"), needs("@s+c@1.0.0", "a", "a@1.0.0"), direct("@s/c", "@s+c@1.0.0")),
					"new, 4 added (new code): npm @s/c 1.0.0, STORE/@s+c@1.0.0/node_modules/@s/c: FILES(STORE/@s+c@1.0.0/node_modules/@s/c) STORE/@s+c@1.0.0/node_modules/a node_modules/@s/c\n"},
				{"all is gone", base, lock().with(base.removed()),
					"routine, 4 deleted (removed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a\n" +
						"routine, 3 deleted (removed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},

				{"an upgrade after the first install", first, base.with(upgrade),
					"new, direct, 3 added (new code): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"new, 2 added (new code): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a)\n" +
						"changed, 4 added (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"},
				{"an edit that says a version which the lockfile had before", base.with(lock("a 1.0.0 1", "a 2.0.0 3", "b 1.0.0 2")), lock("a 3.0.0 7", "b 1.0.0 2").with(unpacked(in("a@1.0.0"), "2.0.0", "edited")),
					"drift, 2 changed (files changed, in no lockfile): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a)\n" +
						"routine (removed): npm a 1.0.0, LOCK\n" +
						"routine (no code changed): npm a 2.0.0 to 3.0.0, LOCK\n"},
				{"from npm", npms, fromNPM,
					"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"changed, 4 added (same files as another copy of it): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm a 1.0.0, node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm b 1.0.0, node_modules/b\n" +
						"routine (same pins): npm LOCK, LOCK\n"},
				{"from npm, whose lockfile stays", npms, fromNPM.with(files{"package-lock.json": npms["package-lock.json"]}),
					"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"changed, 4 added (same files as another copy of it): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm a 1.0.0, node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm b 1.0.0, node_modules/b\n" +
						"routine (same pins): npm LOCK, LOCK\n"},
				{"from npm, with an upgrade", npms, fromNPM.with(upgrade),
					"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"changed, 2 added (same files as another copy of it): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a)\n" +
						"changed, 4 added (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm a 1.0.0, node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm b 1.0.0, node_modules/b\n"},
				{"from npm, with an upgrade, and an edit in the old version", npms, fromNPM.with(upgrade, files{in("a@1.0.0") + "/index.js": "edited"}),
					"drift, 2 added (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a)\n" +
						"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"changed, 4 added (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm a 1.0.0, node_modules/a\n" +
						"routine, direct, 2 deleted (removed): npm b 1.0.0, node_modules/b\n"},
				{"from npm, with an upgrade of one that has another in its archive", brought, fromOne,
					"changed, 4 added (same files as another copy of it): " + kept +
						"changed, 5 added (new version, changed code): npm b 1.0.0 to 2.0.0, STORE/b@2.0.0/node_modules/b: STORE/b@2.0.0/node_modules/b/index.js FILES(STORE/b@2.0.0/node_modules/b/node_modules/z) STORE/b@2.0.0/node_modules/b/package.json node_modules/b\n" + went},
				{"from npm, with such an upgrade, and an edit in what the old version has", brought, fromOne.with(files{in("b@1.0.0") + "/node_modules/z/index.js": "edited"}),
					"drift, 4 added (files changed, same version): " + kept +
						"changed, 5 added (new version, changed code): npm b 1.0.0 to 2.0.0, STORE/b@2.0.0/node_modules/b: STORE/b@2.0.0/node_modules/b/index.js FILES(STORE/b@2.0.0/node_modules/b/node_modules/z) STORE/b@2.0.0/node_modules/b/package.json node_modules/b\n" + went},
				{"an install, and then the project drops one", first.with(lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3")), base.with(pack("c@1.0.0", "c")),
					"new, direct, 3 added (new code): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"new, 4 added (new code): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"new, 2 added (new code): npm c 1.0.0, STORE/c@1.0.0/node_modules/c: FILES(STORE/c@1.0.0/node_modules/c)\n" +
						"routine (removed): npm c 1.0.0, LOCK\n"},
				{"an upgrade of what the project has, beside an old lockfile of npm's", base.with(files{"package-lock.json": npms["package-lock.json"]}), lock("a 1.0.0 1", "b 2.0.0 3").with(pack("b@2.0.0", "b2"), needs("b@2.0.0", "a", "a@1.0.0"), direct("b", "b@2.0.0")),
					"changed, direct, 3 added, 1 changed (new version, changed code): npm b 1.0.0 to 2.0.0, STORE/b@2.0.0/node_modules/b: STORE/b@2.0.0/node_modules/a FILES(STORE/b@2.0.0/node_modules/b) node_modules/b\n"},
				{"a link in a project of npm's below it", base.with(under("app", npms)), under("app", unpacked("node_modules/a", "1.0.0", "a").removed()).with(ties("app/node_modules/a", "../../"+in("a@1.0.0"))),
					"drift, direct, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, app/node_modules/a: app/node_modules/a FILES(app/node_modules/a)\n"},
				{"such a link, beside an empty lockfile", base.with(under("app", npms.with(lock()))), under("app", unpacked("node_modules/a", "1.0.0", "a").removed()).with(ties("app/node_modules/a", "../../"+in("a@1.0.0"))),
					"drift, direct, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, app/node_modules/a: app/node_modules/a FILES(app/node_modules/a)\n"},

				{"an edit", base, files{in("a@1.0.0") + "/index.js": "edited"},
					"drift, 1 changed (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a/index.js\n"},
				{"an edit beside an upgrade", base, upgrade.with(files{in("b@1.0.0") + "/index.js": "edited"}),
					"drift, direct, 1 changed (files changed, same version): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: STORE/b@1.0.0/node_modules/b/index.js\n" +
						"changed, 2 added, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"},
				{"an entry of its own for a version that is there", base, pack("a@1.0.0_b@1.0.0", "a"),
					"changed, 2 added (same files as another copy of it): npm a 1.0.0, STORE/a@1.0.0_b@1.0.0/node_modules/a: FILES(STORE/a@1.0.0_b@1.0.0/node_modules/a)\n"},
				{"an entry of its own for a version that is there, with an edit", base, pack("a@1.0.0_b@1.0.0", "edited"),
					"drift, 2 added (files changed, same version): npm a 1.0.0, STORE/a@1.0.0_b@1.0.0/node_modules/a: FILES(STORE/a@1.0.0_b@1.0.0/node_modules/a)\n"},
				{"an entry whose name says another version", base, unpacked(in("a@3.0.0"), "1.0.0", "edited"),
					"drift, 2 added (files changed, same version): npm a 1.0.0, STORE/a@3.0.0/node_modules/a: FILES(STORE/a@3.0.0/node_modules/a)\n"},
				{"an entry that no lockfile has", base, pack("a@3.0.0", "x").with(needs("b@1.0.0", "a", "a@3.0.0")),
					"drift, 2 added, 1 changed (files changed, in no lockfile): npm a, STORE/a@3.0.0/node_modules/a: FILES(STORE/a@3.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a\n"},
				{"a package beside another in its entry", base, unpacked(tool.store+"a@1.0.0/node_modules/x", "1.0.0", "x"),
					"drift, 2 added (files changed, in no lockfile): npm x, STORE/a@1.0.0/node_modules/x: FILES(STORE/a@1.0.0/node_modules/x)\n"},
				{"a file in an entry", base, files{tool.store + "a@1.0.0/x.js": "x"},
					"new, 1 added (new code): npm " + path.Base(tool.store) + ", " + path.Clean(tool.store) + ": STORE/a@1.0.0/x.js\n"},
				{"a file in the node_modules/ of an entry", base, files{tool.store + "a@1.0.0/node_modules/x.js": "x"},
					"drift, 1 added (files changed, in no lockfile): npm x.js, STORE/a@1.0.0/node_modules/x.js: STORE/a@1.0.0/node_modules/x.js\n"},

				{"a link to another version", two, needs("b@1.0.0", "a", "a@2.0.0"),
					"changed, 1 changed (only links to it changed): npm a 2.0.0, STORE/a@2.0.0/node_modules/a: STORE/b@1.0.0/node_modules/a\n"},
				{"a new link of the project's", base, direct("a", "a@1.0.0"),
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: node_modules/a\n"},
				{"a new link beside a file of the tool's own", base.with(files{tool.store + "lock.yaml": "1"}), files{tool.store + "lock.yaml": "2"}.with(ties(tool.store+"node_modules/b", "../b@1.0.0/node_modules/b")),
					"new, 1 changed (new code): npm " + path.Base(tool.store) + ", " + path.Clean(tool.store) + ": STORE/lock.yaml\n" +
						"changed, direct, 1 added (only links to it changed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: STORE/node_modules/b\n"},
				{"a link that is gone", base, files{"node_modules/b": gone},
					"routine, 1 deleted (only links to it changed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},
				{"another name that a new package has for one", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3", other("1.0.0")).with(pack("c@1.0.0", "c"), ties(tool.store+"c@1.0.0/node_modules/other", "../../a@1.0.0/node_modules/a")),
					"new, 3 added (new code): npm c 1.0.0, STORE/c@1.0.0/node_modules/c: FILES(STORE/c@1.0.0/node_modules/c) STORE/c@1.0.0/node_modules/other\n" +
						"routine (no code changed): npm other 1.0.0 => npm:a, LOCK\n"},
				{"another name that no lockfile has", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(pack("c@1.0.0", "c"), ties(tool.store+"c@1.0.0/node_modules/other", "../../a@1.0.0/node_modules/a")),
					"drift, 1 added (files changed, in no lockfile): npm other, STORE/c@1.0.0/node_modules/other: STORE/c@1.0.0/node_modules/other\n" +
						"new, 2 added (new code): npm c 1.0.0, STORE/c@1.0.0/node_modules/c: FILES(STORE/c@1.0.0/node_modules/c)\n"},
				{"a link of a new package to one that isn't there", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(pack("c@1.0.0", "c"), needs("c@1.0.0", "q", "q@1.0.0")),
					"drift, 1 added (files changed, in no lockfile): npm q, STORE/c@1.0.0/node_modules/q: STORE/c@1.0.0/node_modules/q\n" +
						"new, 2 added (new code): npm c 1.0.0, STORE/c@1.0.0/node_modules/c: FILES(STORE/c@1.0.0/node_modules/c)\n"},
				{"another name that the lockfile has for another version", base, lock("a 1.0.0 1", "a 1.5.0 7", "b 1.0.0 2", "c 1.0.0 3", other("1.5.0")).with(pack("c@1.0.0", "c"), ties(tool.store+"c@1.0.0/node_modules/other", "../../a@1.0.0/node_modules/a")),
					"drift, 1 added (files changed, in no lockfile): npm other, STORE/c@1.0.0/node_modules/other: STORE/c@1.0.0/node_modules/other\n" +
						"new, 2 added (new code): npm c 1.0.0, STORE/c@1.0.0/node_modules/c: FILES(STORE/c@1.0.0/node_modules/c)\n" +
						"routine (no code changed): npm a 1.5.0, LOCK\nroutine (no code changed): npm other 1.5.0 => npm:a, LOCK\n"},
				{"an upgrade of what a package has another name for", base.with(lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3", other("1.0.0")), pack("c@1.0.0", "c"), ties(tool.store+"c@1.0.0/node_modules/other", "../../a@1.0.0/node_modules/a")),
					lock("a 1.0.0 1", "a 1.5.0 7", "b 1.0.0 2", "c 1.0.0 3", other("1.5.0")).with(pack("a@1.5.0", "a5"), ties(tool.store+"c@1.0.0/node_modules/other", "../../a@1.5.0/node_modules/a")),
					"new, 2 added, 1 changed (new code): npm a 1.5.0, STORE/a@1.5.0/node_modules/a: FILES(STORE/a@1.5.0/node_modules/a) STORE/c@1.0.0/node_modules/other\n"},
				{"a link to another package", base, direct("b", "a@1.0.0"),
					"drift, direct, 1 changed (files changed, in no lockfile): npm b, node_modules/b: node_modules/b\n"},
				{"a link to a part of a package", base.with(unpacked(in("b@1.0.0")+"/sub/b", "1.0.0", "x")), ties("node_modules/b", strings.TrimPrefix(in("b@1.0.0"), "node_modules/")+"/sub/b"),
					"drift, direct, 1 changed (files changed, in no lockfile): npm b, node_modules/b: node_modules/b\n"},
				{"a link to itself", base, needs("b@1.0.0", "a", "b@1.0.0").with(ties(tool.store+"b@1.0.0/node_modules/a", "a")),
					"drift, 1 changed (files changed, in no lockfile): npm a, STORE/b@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/a\n"},
				{"a link to a folder of the project", base.with(unpacked("packages/a", "1.0.0", "x")), ties(tool.store+"b@1.0.0/node_modules/a", "../../../../packages/a"),
					"drift, 1 changed (files changed, in no lockfile): npm a, STORE/b@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/a\n"},
				{"an absolute link", base, ties("node_modules/b", "/workspace/"+in("b@1.0.0")),
					"drift, direct, 1 changed (files changed, in no lockfile): npm b, node_modules/b: node_modules/b\n"},
				{"a package in the place of a link", base, files{"node_modules/b": gone}.with(unpacked("node_modules/b", "1.0.0", "edited")),
					"drift, direct, 2 added (files changed, same version): npm b 1.0.0, node_modules/b: FILES(node_modules/b)\n" +
						"routine, 1 deleted (only links to it changed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},
				{"the same package in the place of a link", base, files{"node_modules/b": gone}.with(unpacked("node_modules/b", "1.0.0", "b")),
					"changed, direct, 2 added (same files as another copy of it): npm b 1.0.0, node_modules/b: FILES(node_modules/b)\n" +
						"routine, 1 deleted (only links to it changed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},
				{"a link in the place of a package", base, pack("a@1.0.0", "").removed().with(ties(in("a@1.0.0"), "../../b@1.0.0/node_modules/b")),
					"drift, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a FILES(STORE/a@1.0.0/node_modules/a)\n"},
				{"a link in the place of a package, to one that no lockfile has", base, pack("a@1.0.0", "").removed().with(ties(in("a@1.0.0"), "../../a@3.0.0/node_modules/a"), pack("a@3.0.0", "x")),
					"drift, 3 added (files changed, in no lockfile): npm a, STORE/a@3.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a FILES(STORE/a@3.0.0/node_modules/a)\n" +
						"routine, 2 deleted (removed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a\n"},
				{"a link in the place of a package, to the project", base.with(unpacked("packages/a", "1.0.0", "x")), pack("a@1.0.0", "").removed().with(ties(in("a@1.0.0"), "../../../../packages/a")),
					"drift, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a FILES(STORE/a@1.0.0/node_modules/a)\n"},
				{"a link to a package inside another one", base.with(unpacked(in("b@1.0.0")+"/node_modules/a", "0.5.0", "x")), ties(tool.store+"node_modules/a", "../b@1.0.0/node_modules/b/node_modules/a"),
					"drift, 1 changed (files changed, in no lockfile): npm a, STORE/node_modules/a: STORE/node_modules/a\n"},
				{"a link in the place of the node_modules/ of an entry", base.with(unpacked("other/a", "1.0.0", "x")), pack("a@1.0.0", "").removed().with(ties(tool.store+"a@1.0.0/node_modules", "../../../other")),
					"drift, 1 added (files changed, in no lockfile): npm node_modules, STORE/a@1.0.0/node_modules: STORE/a@1.0.0/node_modules\n" +
						"routine, 2 deleted (removed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a\n"},
				{"an entry beside a file with the name of the package", base.with(files{"lib/node_modules/a": "x"}), pack("a@1.0.0_b@1.0.0", "edited"),
					"drift, 2 added (files changed, same version): npm a 1.0.0, STORE/a@1.0.0_b@1.0.0/node_modules/a: FILES(STORE/a@1.0.0_b@1.0.0/node_modules/a)\n"},

				{"a command in an entry", base.with(files{in("a@1.0.0") + "/package.json": `{"name": "a", "version": "1.0.0", "bin": "index.js"}`}), files{tool.store + "b@1.0.0/node_modules/.bin/a": link + "../../../a@1.0.0/node_modules/a/index.js"},
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/.bin/a\n"},
				{"a command by way of a link", base.with(files{in("a@1.0.0") + "/package.json": `{"name": "a", "version": "1.0.0", "bin": "index.js"}`}), files{tool.store + "b@1.0.0/node_modules/.bin/a": link + "../a/index.js"},
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/.bin/a\n"},
			}...)

			if tool.lock == "bun.lock" { // here the folder of a package has its own name, and the lockfile has no version for one that isn't from a registry (#1126)
				for _, by := range []struct{ entry, text, source string }{
					{"g@git+https+++e.example+g.git+0a1b0a1", `"g@git+https://e.example/g.git#0a1b0a1", {}, "0a1b0a1"`, "git+https://e.example/g.git#0a1b0a1"},
					{"g@https+++e.example+g.tgz", `"g@https://e.example/g.tgz", {}, "sha512-` + digest('5', 64) + `"`, "https://e.example/g.tgz"},
				} {
					at := tool.store + by.entry + "/node_modules/g"
					first := lock("    \"h\": [" + by.text + "],\n\n").with(files{"package.json": `{"dependencies": {"h": "x"}}`})
					has := func(at, text string) files {
						return files{at + "/package.json": `{"name": "g", "version": "1.0.0"}`, at + "/index.js": text}
					}
					base := first.with(has(at, "g"), ties("node_modules/h", strings.TrimPrefix(at, "node_modules/")))
					other := first.with(has("node_modules/h", "g")) // the other layout
					name, pin := "another name for one from "+by.source, "npm h => npm:g from "+by.source+", "
					inStore, went := pin+at+": FILES("+at+") node_modules/h\n", "routine, direct, 2 deleted (removed): "+pin+"node_modules/h\n"
					check([]row{
						{name, first, base, "new, 3 added (new code): " + inStore},
						{name + ", and an edit", base, has(at, "edited"), "drift, 1 changed (files changed, same version): " + pin + at + ": " + at + "/index.js\n"},
						{name + ", from the other layout", other, has("node_modules/h", "g").removed().with(base), "changed, 3 added (same files as another copy of it): " + inStore + went},
						{name + ", from the other layout, and an edit", other, has("node_modules/h", "g").removed().with(base, has(at, "edited")), "drift, 3 added (files changed, same version): " + inStore + went},
					}...)
				}
			}

			// with a registry of the project's own. pnpm-lock.yaml doesn't name it if the project's settings do
			const mirror = " => https://mirror.example"
			ofMirror := npms.with(files{"package-lock.json": npm(npmMirrored("node_modules/a", "1.0.0", '1'), npmMirrored("node_modules/b", "1.0.0", '2'))})
			mine, newer := lock(mirrored(tool.lock, "a", "1.0.0", '1'), mirrored(tool.lock, "b", "1.0.0", '2')), lock(mirrored(tool.lock, "a", "2.0.0", '3'), mirrored(tool.lock, "b", "1.0.0", '2'))
			of, newA := mirror, "changed, direct, 3 added (same files as another copy of it): npm b 1.0.0"+mirror+", STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n"+
				"changed, 4 added (new version, changed code): npm a 1.0.0"+mirror+" to 2.0.0"+mirror+", STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"
			if tool.lock == "pnpm-lock.yaml" {
				mine, newer = lock("a 1.0.0 1", "b 1.0.0 2"), lock("a 2.0.0 3", "b 1.0.0 2")
				of = ""
				newA = "anomaly, 4 added (other source): npm a 1.0.0" + mirror + " to 2.0.0, STORE/a@2.0.0/node_modules/a: FILES(STORE/a@2.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
					"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n"
			}
			upgraded := fromNPM.with(upgrade, newer)
			delete(upgraded, in("a@1.0.0")+"/index.js")
			delete(upgraded, in("a@1.0.0")+"/package.json")
			check(row{"from npm, with a registry of its own", ofMirror, fromNPM.with(mine),
				"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0" + of + ", STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
					"changed, 4 added (same files as another copy of it): npm a 1.0.0" + of + ", STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
					"routine, direct, 2 deleted (removed): npm a 1.0.0" + mirror + ", node_modules/a\nroutine, direct, 2 deleted (removed): npm b 1.0.0" + mirror + ", node_modules/b\n" +
					"routine (same pins): npm LOCK, LOCK\n"},
				row{"from npm, with a registry of its own, and an edit", ofMirror, fromNPM.with(mine, files{in("a@1.0.0") + "/index.js": "edited"}),
					"drift, 4 added (files changed, same version): npm a 1.0.0" + of + ", STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n" +
						"changed, direct, 3 added (same files as another copy of it): npm b 1.0.0" + of + ", STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"routine, direct, 2 deleted (removed): npm a 1.0.0" + mirror + ", node_modules/a\nroutine, direct, 2 deleted (removed): npm b 1.0.0" + mirror + ", node_modules/b\n" +
						"routine (same pins): npm LOCK, LOCK\n"},
				row{"from npm, with a registry of its own, and an upgrade", ofMirror, upgraded,
					newA + "routine, direct, 2 deleted (removed): npm a 1.0.0" + mirror + ", node_modules/a\nroutine, direct, 2 deleted (removed): npm b 1.0.0" + mirror + ", node_modules/b\n"})

			// a package a with an m in its archive, and with a z that the tool put beside that one
			withM := func(at string) files {
				return unpacked(at, "1.0.0", "a").with(files{at + "/package.json": `{"name": "a", "version": "1.0.0", "bundleDependencies": ["m"]}`}, unpacked(at+"/node_modules/m", "1.0.0", "m"))
			}
			pins := []string{"a 1.0.0 1", "z 1.0.0 3", "z 2.0.0 5"}
			stored := lock(pins...).with(withM(in("a@1.0.0")), pack("z@1.0.0", "z1"), pack("z@2.0.0", "z2"), needs("a@1.0.0", "z", "z@1.0.0"), direct("a", "a@1.0.0"), direct("z", "z@2.0.0"))
			flat := withM("node_modules/a").with(unpacked("node_modules/a/node_modules/z", "1.0.0", "z1"), unpacked("node_modules/z", "2.0.0", "z2"))
			toFlat := "changed, 4 added (same files as another copy of it): npm a 1.0.0, node_modules/a: node_modules/a/index.js FILES(node_modules/a/node_modules/m) node_modules/a/package.json\n" +
				"changed, 2 added (same files as another copy of it): npm z 1.0.0, node_modules/a/node_modules/z: FILES(node_modules/a/node_modules/z)\n" +
				"changed, 2 added (same files as another copy of it): npm z 2.0.0, node_modules/z: FILES(node_modules/z)\n"
			noStore := "routine, 5 deleted (removed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a\nroutine, 3 deleted (removed): npm z 1.0.0, STORE/z@1.0.0/node_modules/z\nroutine, 3 deleted (removed): npm z 2.0.0, STORE/z@2.0.0/node_modules/z\n"
			early, late := "", "routine (same pins): npm LOCK, LOCK\n"
			if tool.lock == "bun.lock" { // it comes before node_modules/
				early, late = late, early
			}
			check(row{"to yarn, which puts one beside what is in an archive", stored, stored.removed().with(flat, files{"yarn.lock": yarnLock(pins...)}),
				toFlat + noStore + "routine (same pins): npm yarn.lock, yarn.lock\n"},
				row{"to yarn, and an edit in the one beside it", stored, stored.removed().with(flat, files{"yarn.lock": yarnLock(pins...), "node_modules/a/node_modules/z/index.js": "edited"}),
					"drift, 2 added (files changed, same version): npm z 1.0.0, node_modules/a/node_modules/z: FILES(node_modules/a/node_modules/z)\n" +
						"changed, 4 added (same files as another copy of it): npm a 1.0.0, node_modules/a: node_modules/a/index.js FILES(node_modules/a/node_modules/m) node_modules/a/package.json\n" +
						"changed, 2 added (same files as another copy of it): npm z 2.0.0, node_modules/z: FILES(node_modules/z)\n" +
						noStore + "routine (same pins): npm yarn.lock, yarn.lock\n"},
				row{"to npm, which puts one beside what is in an archive", stored, stored.removed().with(flat, files{"package-lock.json": npm("node_modules/a 1.0.0 49", `"node_modules/a/node_modules/m": {"version": "1.0.0", "inBundle": true}`, "node_modules/a/node_modules/z 1.0.0 51", "node_modules/z 2.0.0 53")}),
					toFlat + "changed (bundled, no code changed): npm m 1.0.0 => bundled, package-lock.json\n" + noStore},
				row{"from yarn, which put one beside what is in an archive", flat.with(files{"yarn.lock": yarnLock(pins...)}), flat.removed().with(stored, files{"yarn.lock": gone}),
					"changed, 5 added (same files as another copy of it): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a/index.js FILES(STORE/a@1.0.0/node_modules/a/node_modules/m) STORE/a@1.0.0/node_modules/a/package.json node_modules/a\n" +
						"changed, 3 added (same files as another copy of it): npm z 1.0.0, STORE/z@1.0.0/node_modules/z: STORE/a@1.0.0/node_modules/z FILES(STORE/z@1.0.0/node_modules/z)\n" +
						"changed, 3 added (same files as another copy of it): npm z 2.0.0, STORE/z@2.0.0/node_modules/z: FILES(STORE/z@2.0.0/node_modules/z) node_modules/z\n" + early +
						"routine, 4 deleted (removed): npm a 1.0.0, node_modules/a\nroutine, 2 deleted (removed): npm z 1.0.0, node_modules/a/node_modules/z\nroutine, 2 deleted (removed): npm z 2.0.0, node_modules/z\n" + late},
				row{"the first install, and a build", first, base.with(under(".next/standalone", pack("a@1.0.0", "less"))),
					"new, direct, 3 added (new code): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"new, 2 added (new code): npm a 1.0.0, .next/standalone/STORE/a@1.0.0/node_modules/a: FILES(.next/standalone/STORE/a@1.0.0/node_modules/a)\n" +
						"new, 4 added (new code): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"},
				row{"the install after an old build", first.with(under(".next/standalone", pack("a@1.0.0", "less"))), base,
					"new, direct, 3 added (new code): npm b 1.0.0, STORE/b@1.0.0/node_modules/b: FILES(STORE/b@1.0.0/node_modules/b) node_modules/b\n" +
						"new, 4 added (new code): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a) STORE/b@1.0.0/node_modules/a STORE/node_modules/a\n"})
			if tool.lock == "pnpm-lock.yaml" { // it has 0.0.0 for one without a version
				bare := func(at, text string) files {
					return files{at + "/package.json": `{"name": "a"}`, at + "/index.js": text}
				}
				none := lock("a 0.0.0 1").with(bare(in("a@0.0.0"), "a"), direct("a", "a@0.0.0"))
				check(row{"one without a version, to yarn", none, none.removed().with(bare("node_modules/a", "a"), files{"yarn.lock": yarnLock("a 0.0.0 1")}),
					"changed, 2 added (same files as another copy of it): npm a 0.0.0, node_modules/a: FILES(node_modules/a)\n" +
						"routine, 3 deleted (removed): npm a 0.0.0, STORE/a@0.0.0/node_modules/a\nroutine (same pins): npm yarn.lock, yarn.lock\n"},
					row{"one without a version, to yarn, and an edit", none, none.removed().with(bare("node_modules/a", "edited"), files{"yarn.lock": yarnLock("a 0.0.0 1")}),
						"drift, 2 added (files changed, same version): npm a 0.0.0, node_modules/a: FILES(node_modules/a)\n" +
							"routine, 3 deleted (removed): npm a 0.0.0, STORE/a@0.0.0/node_modules/a\nroutine (same pins): npm yarn.lock, yarn.lock\n"},
					row{"one without a version, and an edit", none, bare(in("a@0.0.0"), "edited"),
						"drift, 1 changed (files changed, same version): npm a 0.0.0, STORE/a@0.0.0/node_modules/a: STORE/a@0.0.0/node_modules/a/index.js\n"})
			}
			if tool.lock == "bun.lock" { // in the others such a package has a pin with its own name too
				row{"a new package that only has another name", lock("b 1.0.0 2"), lock("b 1.0.0 2", other("1.0.0")).with(pack("a@1.0.0", "a"), ties("node_modules/other", ".bun/a@1.0.0/node_modules/a")),
					inFull("new, 3 added (new code): npm other 1.0.0 => npm:a, node_modules/.bun/a@1.0.0/node_modules/a: FILES(node_modules/.bun/a@1.0.0/node_modules/a) node_modules/other\n", "")}.check(t, "")

				const at = "node_modules/.bun/a@1.0.0/node_modules/a"
				mine := lock(myA(tool.lock, "1.0.0", '1')).with(asA(at, "1.0.0", "a"), direct("my-a", "a@1.0.0"))
				old := files{"package-lock.json": npm(`"node_modules/my-a": {"name": "a", "version": "1.0.0", "integrity": "sha512-` + digest('1', 64) + `"}`)}.with(asA("node_modules/my-a", "1.0.0", "a"))
				row{"from npm, with another name for it", old, old.removed().with(mine),
					inFull("changed, 3 added (same files as another copy of it): npm my-a 1.0.0 => npm:a, "+at+": FILES("+at+") node_modules/my-a\n"+
						"routine (same pins): npm LOCK, LOCK\nroutine, 2 deleted (removed): npm a 1.0.0, node_modules/my-a\n", tool.lock)}.check(t, "")
				row{"its own name for one that had another, with another hash and an edit", mine, lock("a 1.0.0 9").with(files{"node_modules/my-a": gone, at + "/index.js": "edited"}, direct("a", "a@1.0.0")),
					inFull("drift, 1 added, 1 changed, 1 deleted (files changed, same version): npm a 1.0.0 => npm:a to 1.0.0, "+at+": "+at+"/index.js node_modules/a node_modules/my-a\n"+
						"routine (removed): npm my-a 1.0.0 => npm:a, LOCK\n", tool.lock)}.check(t, "")
			}
		})
	}
}

// TestBunTags: bun puts a file into a package from git or from an address of its own that says which one it is. That is no part of the package.
func TestBunTags(t *testing.T) {
	const a, d, g, tag = "node_modules/a", "node_modules/b/node_modules/a", "node_modules/g", "/.bun-tag"
	const one, two = "abababababababababababababababababababab", "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	lock := func(pins ...string) files { return files{"bun.lock": bunLock(append(pins, "b 1.0.0 2")...)} }
	address, says := lock(otherA["bun.lock"]), "sha512-"+digest('9', 64)
	without := address.with(unpacked(a, "1.0.0", "a"), unpacked("node_modules/b", "1.0.0", "b"))
	with := without.with(files{a + tag: says})
	git := func(commit string) files { return lock(gitG["bun.lock"](commit)).with(files{g + tag: commit}) }
	in := func(entry string) string { return "node_modules/.bun/" + entry + "/node_modules/a" }
	const old, now = "a@https+++e.example+a.tgz", "a@https+++e.example+a.tgz+0123456789abcdef"
	const its, itsD = "npm a => https://e.example/a.tgz, node_modules/a: ", "npm a => https://e.example/a.tgz, " + d + ": " + d + "/.bun-tag FILES(" + d + ")\n"
	const commits = "npm g => git+https://e.example/g.git#" + one + " to => git+https://e.example/g.git#" + two + ", node_modules/g: "
	const linked, odd = "changed, 1 added (only links to it changed): " + its + a + tag + "\n", "drift, 1 added (files changed, same version): " + its + a + tag + "\n"
	const text = "changed (same pins, other text): npm bun.lock, bun.lock\n"
	for _, r := range []row{
		{"a first install", lock().with(unpacked("node_modules/b", "1.0.0", "b")), with, "new, 3 added (new code): " + its + "node_modules/a/.bun-tag FILES(node_modules/a)\n"},
		{"by a newer bun", without, files{a + tag: says}, linked},
		{"by a newer bun, and an edit", without, files{a + tag: says, a + "/index.js": "edited"}, "drift, 1 added, 1 changed (files changed, same version): " + its + "node_modules/a/.bun-tag node_modules/a/index.js\n"},
		{"by an older bun", with, files{a + tag: gone}, "routine, 1 deleted (only links to it changed): npm a => https://e.example/a.tgz, node_modules/a\n"},
		{"from the registry", without.with(lock("a 1.0.0 9")), address.with(files{a + tag: says}),
			text + strings.Replace(linked, "npm a", "npm a 1.0.0 to", 1)},
		{"to the registry", with, lock("a 1.0.0 9").with(files{a + tag: gone}),
			text + "routine, 1 deleted (only links to it changed): npm a => https://e.example/a.tgz, node_modules/a\n"},
		{"another copy", without, unpacked(d, "1.0.0", "a").with(files{d + tag: says}), "changed, 3 added (same files as another copy of it): " + itsD},
		{"another copy, and an edit", without, unpacked(d, "1.0.0", "edited").with(files{d + tag: says}), "drift, 3 added (files changed, same version): " + itsD},
		{"another copy, from the registry", with, lock("a 1.0.0 9").with(unpacked(d, "1.0.0", "a")),
			text + "changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
		{"in a store, by a newer bun", address.with(unpacked(in(old), "1.0.0", "a"), files{a: link + ".bun/" + old + "/" + a}), unpacked(in(old), "", "").removed().with(unpacked(in(now), "1.0.0", "a"), files{in(now) + tag: says, a: link + ".bun/" + now + "/" + a}),
			"changed, 3 added, 1 changed (same files as another copy of it): npm a => https://e.example/a.tgz, " + in(now) + ": " + in(now) + "/.bun-tag FILES(" + in(now) + ") node_modules/a\n" +
				"routine, 2 deleted (removed): npm a => https://e.example/a.tgz, " + in(old) + "\n"},
		{"another commit with the same files", git(one).with(unpacked(g, "1.0.0", "g")), git(two), "anomaly, 1 changed (other source): " + commits + "node_modules/g/.bun-tag\n"},
		{"another commit", git(one).with(unpacked(g, "1.0.0", "g")), git(two).with(unpacked(g, "1.1.0", "g11")), "anomaly, 3 changed (other source): " + commits + "node_modules/g/.bun-tag FILES(node_modules/g)\n"},
		{"from yarn", files{"yarn.lock": yarnLock(otherA["yarn.lock"], "b 1.0.0 2")}.with(unpacked(a, "1.0.0", "a"), unpacked("node_modules/b", "1.0.0", "b")), files{"yarn.lock": gone, "bun.lock": address["bun.lock"], a + tag: says},
			strings.Replace(linked, "npm a", "npm a 1.0.0 => https://e.example/a.tgz to", 1) + "routine (same pins): npm bun.lock, bun.lock\n"},
		{"the longest one", without, files{a + tag: strings.Repeat("x", 256)}, linked},

		{"one that is too long", without, files{a + tag: strings.Repeat("x", 257)}, odd},
		{"an empty one", without, files{a + tag: ""}, odd},
		{"a program", without, files{a + tag: "run()"}, odd},
		{"a program after its word", without, files{a + tag: says + "\nrun()"}, odd},
		{"a program in place of it", with, files{a + tag: "run()"}, strings.Replace(odd, "added", "changed", 1)},
		{"a program in another copy", without, unpacked(d, "1.0.0", "a").with(files{d + tag: "run()"}), "drift, 3 added (files changed, same version): " + itsD},
		{"a link", without, files{a + tag: link + "index.js"}, odd},
		{"a folder", without, files{a + tag + "/index.js": says}, strings.Replace(odd, tag, tag+"/index.js", 1)},
		{"further down", without, files{a + "/lib" + tag: says}, strings.Replace(odd, tag, "/lib"+tag, 1)},
		{"in no package", without, files{"node_modules" + tag: says}, "new, 1 added (new code): npm .bun-tag, node_modules/.bun-tag: node_modules/.bun-tag\n"},
		{"among the commands", without, files{"node_modules/.bin" + tag: says}, "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/.bun-tag\n"},
		{"in a project of yarn's", files{"yarn.lock": yarnLock(otherA["yarn.lock"])}.with(unpacked(a, "1.0.0", "a")), files{a + tag: says}, strings.Replace(odd, "npm a", "npm a 1.0.0", 1)},
	} {
		r.want = inFull(r.want, "bun.lock")
		r.check(t, "")
	}
}

// TestNativeCommands: bun links the command of esbuild, or of Claude Code, straight to the program of the package that this platform has for it.
func TestNativeCommands(t *testing.T) {
	const bin, store = "node_modules/.bin/", "node_modules/.bun/"
	has := func(at, version, file string) files { // esbuild and the package with its program, each in its folder below at
		return files{at + "/esbuild/package.json": `{"name": "esbuild", "version": "` + version + `", "bin": {"esbuild": "bin/esbuild"}}`, at + "/esbuild/bin/esbuild": "js"}.
			with(unpacked(at+"/@esbuild/linux-x64", version, version), files{at + "/@esbuild/linux-x64/" + file: "program"})
	}
	lock := func(version string) files {
		return files{"bun.lock": bunLock("esbuild "+version+" "+version[2:3], "@esbuild/linux-x64 "+version+" "+version[2:3], "other 1.0.0 1")}
	}
	none := lock("0.1.0").with(unpacked("node_modules/other", "1.0.0", "other"), files{"node_modules/other/bin/esbuild": "x"})
	alone := none.with(unpacked("node_modules/@esbuild/linux-x64", "0.1.0", "0.1.0"), files{"node_modules/@esbuild/linux-x64/bin/esbuild": "program"})
	base := none.with(has("node_modules", "0.1.0", "bin/esbuild"))
	odd := func(name string) string {
		return "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/" + name + "\n"
	}
	entry := func(version string) files { // as bun has them in its store
		es, its := store+"esbuild@"+version+"/node_modules/", store+"@esbuild+linux-x64@"+version+"/node_modules/"
		to := "@esbuild+linux-x64@" + version + "/node_modules/@esbuild/linux-x64"
		w := files{"node_modules/esbuild": link + ".bun/esbuild@" + version + "/node_modules/esbuild", bin + "esbuild": link + "../.bun/" + to + "/bin/esbuild",
			es + "@esbuild/linux-x64": link + "../../../" + to, es + ".bin/esbuild": link + "../../../" + to + "/bin/esbuild"}
		for rel, text := range has("x", version, "bin/esbuild") {
			if rel = strings.TrimPrefix(rel, "x/"); strings.HasPrefix(rel, "@") {
				w[its+rel] = text
			} else {
				w[es+rel] = text
			}
		}
		return w
	}
	const claude = "node_modules/@anthropic-ai/claude-code"
	for _, r := range []row{
		{"a first install", none, base.with(files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"}),
			"new, 4 added (new code): npm @esbuild/linux-x64 0.1.0, node_modules/@esbuild/linux-x64: node_modules/.bin/esbuild node_modules/@esbuild/linux-x64/bin/esbuild node_modules/@esbuild/linux-x64/index.js node_modules/@esbuild/linux-x64/package.json\n" +
				"new, 2 added (new code): npm esbuild 0.1.0, node_modules/esbuild: node_modules/esbuild/bin/esbuild node_modules/esbuild/package.json\n"},
		{"the command alone", base, files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"},
			"changed, 1 added (only links to it changed): npm @esbuild/linux-x64 0.1.0, node_modules/@esbuild/linux-x64: node_modules/.bin/esbuild\n"},
		{"an upgrade in a store", lock("0.1.0").with(entry("0.1.0")), lock("0.2.0").with(entry("0.1.0").removed(), entry("0.2.0")),
			"changed, 5 added, 1 changed (new version, changed code): npm @esbuild/linux-x64 0.1.0 to 0.2.0, STORE/@esbuild+linux-x64@0.2.0/node_modules/@esbuild/linux-x64: node_modules/.bin/esbuild STORE/@esbuild+linux-x64@0.2.0/node_modules/@esbuild/linux-x64/bin/esbuild STORE/@esbuild+linux-x64@0.2.0/node_modules/@esbuild/linux-x64/index.js STORE/@esbuild+linux-x64@0.2.0/node_modules/@esbuild/linux-x64/package.json STORE/esbuild@0.2.0/node_modules/.bin/esbuild STORE/esbuild@0.2.0/node_modules/@esbuild/linux-x64\n" +
				"changed, 2 added, 1 changed (new version, changed code): npm esbuild 0.1.0 to 0.2.0, STORE/esbuild@0.2.0/node_modules/esbuild: STORE/esbuild@0.2.0/node_modules/esbuild/bin/esbuild STORE/esbuild@0.2.0/node_modules/esbuild/package.json node_modules/esbuild\n" +
				"routine, 5 deleted (removed): npm @esbuild/linux-x64 0.1.0, STORE/@esbuild+linux-x64@0.1.0/node_modules/@esbuild/linux-x64\n" +
				"routine, 2 deleted (removed): npm esbuild 0.1.0, STORE/esbuild@0.1.0/node_modules/esbuild\n"},
		{"of Claude Code, which has it elsewhere", files{"bun.lock": bunLock("b 1.0.0 1")}, files{"bun.lock": bunLock("b 1.0.0 1", "@anthropic-ai/claude-code 2.0.0 2", "@anthropic-ai/claude-code-linux-x64 2.0.0 3"),
			bin + "claude": link + "../@anthropic-ai/claude-code-linux-x64/claude"}.with(withBin(claude, "2.0.0", `{"claude": "bin/claude.exe"}`), unpacked(claude+"-linux-x64", "2.0.0", "x"), files{claude + "-linux-x64/claude": "program"}),
			"new, 1 added (new code): npm @anthropic-ai/claude-code 2.0.0, " + claude + ": " + claude + "/package.json\n" +
				"new, 4 added (new code): npm @anthropic-ai/claude-code-linux-x64 2.0.0, " + claude + "-linux-x64: node_modules/.bin/claude " + claude + "-linux-x64/claude " + claude + "-linux-x64/index.js " + claude + "-linux-x64/package.json\n"},

		{"another file of the package", base, files{bin + "esbuild": link + "../@esbuild/linux-x64/index.js"}, odd("esbuild")},
		{"a command that esbuild doesn't have", base, files{bin + "ls": link + "../@esbuild/linux-x64/bin/esbuild"}, odd("ls")},
		{"a command that esbuild doesn't have, with its name", base, files{bin + "index.js": link + "../@esbuild/linux-x64/index.js"}, odd("index.js")},
		{"the same path in another package", base, files{bin + "esbuild": link + "../other/bin/esbuild"}, odd("esbuild")},
		{"of the package without esbuild", alone, files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"}, odd("esbuild")},
		{"in a project of yarn", base.with(files{"bun.lock": gone, "yarn.lock": yarnLock("esbuild 0.1.0 1", "@esbuild/linux-x64 0.1.0 1", "other 1.0.0 1")}), files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"}, odd("esbuild")},
		{"in a project of pnpm", base.with(files{"bun.lock": gone, "pnpm-lock.yaml": pnpmLock("esbuild 0.1.0 1", "@esbuild/linux-x64 0.1.0 1", "other 1.0.0 1")}), files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"}, odd("esbuild")},
		{"in a project of yarn below one of bun", base.with(under("x", base), files{"x/bun.lock": gone, "x/yarn.lock": yarnLock("esbuild 0.1.0 1", "@esbuild/linux-x64 0.1.0 1", "other 1.0.0 1")}), files{"x/" + bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"},
			"drift, 1 added (files changed, in no lockfile): npm .bin, x/node_modules/.bin: x/node_modules/.bin/esbuild\n"},
		{"beside a link that leads out", alone.with(files{"node_modules/esbuild": link + "../../x", "package.json": `{"bin": {"esbuild": "bin/esbuild"}}`}), files{bin + "esbuild": link + "../@esbuild/linux-x64/bin/esbuild"}, odd("esbuild")},
	} {
		r.want = strings.ReplaceAll(r.want, "STORE/", store)
		r.check(t, "")
	}
}
