package depdiff

import (
	"fmt"
	"path"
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
	return eachPin("lockfileVersion: '9.0'\n\npackages:\n", pins, func(_ int, name, version, hash string) string {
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

// removed is none of the files of w.
func (w files) removed() files {
	none := files{}
	for rel := range w {
		none[rel] = gone
	}
	return none
}

// eachTool checks the rows that make gives for each of these lockfiles. In what a row wants, LOCK is the lockfile, and FILES(x) are the two files of
// the package in the folder x.
func eachTool(t *testing.T, rows func(name string, lock func(pins ...string) files) []row) {
	for _, tool := range jsTools {
		t.Run(tool.lock, func(t *testing.T) {
			for _, r := range rows(tool.lock, func(pins ...string) files { return files{tool.lock: tool.write(pins...)} }) {
				r.want = strings.ReplaceAll(r.want, "LOCK", tool.lock)
				for {
					before, rest, ok := strings.Cut(r.want, "FILES(")
					if !ok {
						break
					}
					at, after, _ := strings.Cut(rest, ")")
					r.want = before + at + "/index.js " + at + "/package.json" + after
				}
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
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked(b, "1.0.0", "b"))
		two := lock("a 1.0.0 1", "b 1.0.0 2", "a 0.9.0 3").with(unpacked(a, "1.0.0", "a"), unpacked(b, "1.0.0", "b"), unpacked(d, "0.9.0", "old"))
		inside := base.with(unpacked(a+"/node_modules/z", "1.0.0", "z"))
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
			{"two versions change places", two, unpacked(a, "0.9.0", "old").with(unpacked(d, "1.0.0", "a")),
				"changed, 2 changed (same files as another copy of it): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 0.9.0 to 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"two versions change places, one with an edit", two, unpacked(a, "0.9.0", "edited").with(unpacked(d, "1.0.0", "a")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\n" +
					"changed, 2 changed (same files as another copy of it): npm a 0.9.0 to 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},

			{"an upgrade with what came in its archive", inside, lock("a 2.0.0 3", "b 1.0.0 2").with(unpacked(a, "2.0.0", "a2"), files{a + "/node_modules/z/index.js": "z2"}),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/z/index.js node_modules/a/package.json\n"},
			{"an edit in what came in an archive", inside, files{a + "/node_modules/z/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/node_modules/z/index.js\n"},
			{"a new package in an unchanged one", base, unpacked(a+"/node_modules/z", "1.0.0", "z"),
				"drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a/node_modules/z)\n"},

			{"files right in the tree", base, files{"node_modules/x.js": "x", "node_modules/.yarn-integrity": "x", "node_modules/.cache/x.js": "x"},
				"drift, 1 added (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
					"new, 1 added (new code): npm .cache, node_modules/.cache: node_modules/.cache/x.js\n" +
					"new, 1 added (new code): npm .yarn-integrity, node_modules/.yarn-integrity: node_modules/.yarn-integrity\n"},
		}
	})
}

// TestJSCommands: a link in a .bin/ goes with the package that it leads to. Alone it is no sign if that package names this file for this command.
func TestJSCommands(t *testing.T) {
	const a, b, c = "node_modules/a", "node_modules/b", "node_modules/c"
	bin := func(name, to string) files { return files{"node_modules/.bin/" + name: to} }
	eachTool(t, func(_ string, lock func(...string) files) []row {
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(b, "1.0.0", "b"), files{a + "/package.json": `{"name": "a", "version": "1.0.0", "bin": {"a": "./cli.js", "x": "cli.js"}}`, a + "/cli.js": "a", a + "/index.js": "a"})
		has := base.with(bin("a", link+"../a/cli.js"))
		return []row{
			{"of an upgrade", has, lock("a 2.0.0 3", "b 1.0.0 2").with(files{a + "/package.json": `{"name": "a", "version": "2.0.0", "bin": "cli2.js"}`, a + "/cli2.js": "a2", a + "/cli.js": gone}, bin("a", link+"../a/cli2.js"), bin("a2", link+"../a/index.js")),
				"changed, 2 added, 2 changed, 1 deleted (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/.bin/a node_modules/.bin/a2 node_modules/a/cli.js node_modules/a/cli2.js node_modules/a/package.json\n"},
			{"of a new package", base, lock("a 1.0.0 1", "b 1.0.0 2", "c 1.0.0 3").with(unpacked(c, "1.0.0", "c"), bin("c", link+"../c/index.js")),
				"new, 3 added (new code): npm c 1.0.0, node_modules/c: node_modules/.bin/c FILES(node_modules/c)\n"},
			{"of an unchanged package", base, bin("a", link+"../a/cli.js"), "changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"of an unchanged package, and it is gone", has, bin("a", gone), "routine, 1 deleted (only links to it changed): npm a 1.0.0, node_modules/a\n"},
			{"of an unchanged package whose pin is gone too", has, lock("b 1.0.0 2").with(bin("a", gone)), "routine, 1 deleted (removed): npm a 1.0.0, node_modules/a\n"},
			{"of a package that is gone", has, lock("b 1.0.0 2").with(bin("a", gone), files{a + "/package.json": gone, a + "/cli.js": gone, a + "/index.js": gone}), "routine, 4 deleted (removed): npm a 1.0.0, node_modules/a\n"},
			{"one that the package doesn't name", base, bin("ls", link+"../a/cli.js"), "drift, 1 added (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/.bin/ls\n"},
			{"another file than the package names", has, bin("a", link+"../a/index.js"), "drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"the folder of the package", has, bin("a", link+"../a"), "drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/.bin/a\n"},
			{"a file of another package", has, bin("a", link+"../b/index.js"), "drift, 1 changed (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/.bin/a\n"},
			{"one that the package names and one that it doesn't", base, bin("a", link+"../a/cli.js").with(bin("ls", link+"../a/cli.js")),
				"drift, 2 added (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/.bin/a node_modules/.bin/ls\n"},
			{"a file in its place", has, bin("a", run+"#!/bin/sh\n"), "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
			{"a file of the project", has.with(files{"tool.js": "x"}), bin("a", link+"../../tool.js"), "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
			{"an absolute link", has, bin("a", link+"/workspace/node_modules/a/cli.js"), "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
			{"a longer way", has, bin("a", link+"../b/../a/cli.js"), "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
			{"a link to nothing", has, bin("a", link+"../z/cli.js"), "drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
			{"a file below", has, bin("d/a", "x"), "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/d/a\n"},
			{"a link in the place of all", base, files{"node_modules/.bin": link + "a"}, "drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin\n"},
			{"of a package that a changed one needs", base, lock("a 1.0.0 1", "b 2.0.0 3").with(unpacked(b, "2.0.0", "b2"), files{b + "/node_modules/.bin/a": link + "../../../a/cli.js"}),
				"changed, 1 added, 2 changed (new version, changed code): npm b 1.0.0 to 2.0.0, node_modules/b: node_modules/b/index.js node_modules/b/node_modules/.bin/a node_modules/b/package.json\n"},
			{"of a package that an unchanged one needs", base, files{b + "/node_modules/.bin/a": link + "../../../a/cli.js"},
				"changed, 1 added (only links to it changed): npm a 1.0.0, node_modules/a: node_modules/b/node_modules/.bin/a\n"},
		}
	})
}

// TestJSLinks: a link in the place of a package leads to a folder of the project, for a package of a workspace. In a store it leads to an entry.
func TestJSLinks(t *testing.T) {
	const a, w = "node_modules/a", "node_modules/w"
	eachTool(t, func(_ string, lock func(...string) files) []row {
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked("node_modules/b", "1.0.0", "b"), unpacked("packages/w", "1.0.0", "w"), unpacked("packages/v", "1.0.0", "v"))
		has := base.with(files{w: link + "../packages/w"})
		odd := "drift, 1 changed (files changed, in no lockfile): npm w, node_modules/w: node_modules/w\n"
		return []row{
			{"to the project", base, files{w: link + "../packages/w"}, "new, 1 added (new code): npm w, node_modules/w: node_modules/w\n"},
			{"to another folder of the project", has, files{w: link + "../packages/v"}, "changed, 1 changed (only links to it changed): npm w, node_modules/w: node_modules/w\n"},
			{"one that is gone", has, files{w: gone}, "routine, 1 deleted (removed): npm w, node_modules/w\n"},
			{"to nothing", has, files{w: link + "../packages/z"}, "changed, 1 changed (only links to it changed): npm w, node_modules/w: node_modules/w\n"},
			{"an absolute one", has, files{w: link + "/packages/w"}, odd},
			{"an absolute one that starts with ..", has, files{w: link + "/../packages/w"}, odd},
			{"one that leads out", has, files{w: link + "../../w"}, odd},
			{"on a longer way", has, files{w: link + "../packages/../packages/w"}, odd},
			{"to another package", has, files{w: link + "a"}, odd},
			{"in the place of a package", base, files{a: link + "../packages/w", a + "/index.js": gone, a + "/package.json": gone},
				"drift, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a FILES(node_modules/a)\n"},
			{"a package in the place of one", has, unpacked(w, "1.0.0", "x").with(files{w: gone}),
				"drift, 2 added, 1 deleted (files changed, in no lockfile): npm w, node_modules/w: node_modules/w FILES(node_modules/w)\n"},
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
		in := func(dir string, w files) files {
			under := files{}
			for rel, text := range w {
				under[path.Join(dir, rel)] = text
			}
			return under
		}
		both := unpacked(a, "1.0.0", "a").with(unpacked(b, "1.0.0", "b"))
		base := lock("a 1.0.0 1", "b 1.0.0 2").with(both)
		upgrade := lock("a 2.0.0 3", "b 1.0.0 2").with(unpacked(a, "2.0.0", "a2"))
		upgraded := "changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: FILES(node_modules/a)\n"
		broken, noParse := files{name: base[name] + "\""}, "anomaly (doesn't parse): npm LOCK, LOCK\n"
		app := in("app", both)
		rows := []row{
			{"another tool's that has what an edit says", base, beside("a 9.9.9 7").with(unpacked(a, "9.9.9", "edited")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 9.9.9, OTHER\n"},
			{"npm's that has what an edit says", base, npms(a + " 9.9.9 7").with(unpacked(a, "9.9.9", "edited")),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 9.9.9, package-lock.json\n"},
			{"an upgrade in two", base.with(beside("a 1.0.0 1", "b 1.0.0 2")), upgrade.with(beside("a 2.0.0 3", "b 1.0.0 2")), upgraded},
			{"an upgrade in one of two", base.with(beside("a 1.0.0 1", "b 1.0.0 2")), upgrade,
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"an upgrade beside an old one of npm's", base.with(npms(a+" 1.0.0 49", b+" 1.0.0 50")), upgrade,
				"drift, 2 changed (files changed, same version): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},

			{"another tool", base, files{name: gone}.with(beside("a 1.0.0 1", "b 1.0.0 2")),
				"routine (no code changed): npm a 1.0.0, OTHER\nroutine (no code changed): npm b 1.0.0, OTHER\n"},
			{"another tool and an edit", base, files{name: gone}.with(beside("a 1.0.0 1", "b 1.0.0 2"), edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, OTHER\nroutine (no code changed): npm b 1.0.0, OTHER\n"},
			{"another tool and an upgrade", base, files{name: gone}.with(beside("a 2.0.0 3", "b 1.0.0 2"), unpacked(a, "2.0.0", "a2")),
				upgraded + "routine (no code changed): npm b 1.0.0, OTHER\n"},
			{"another tool and an older version", base, files{name: gone}.with(beside("a 0.9.0 3", "b 1.0.0 2"), unpacked(a, "0.9.0", "old")),
				"anomaly, 2 changed (downgrade): npm a 1.0.0 to 0.9.0, node_modules/a: FILES(node_modules/a)\nroutine (no code changed): npm b 1.0.0, OTHER\n"},
			{"from npm", npms(a+" 1.0.0 49", b+" 1.0.0 50").with(both), files{"package-lock.json": gone}.with(lock("a 1.0.0 1", "b 1.0.0 2"), edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, LOCK\nroutine (no code changed): npm b 1.0.0, LOCK\n"},

			{"a broken one", base, broken,
				noParse},
			{"a broken one and an edit", base, broken.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" + noParse},
			{"a broken one and an upgrade", base, broken.with(unpacked(a, "2.0.0", "a2")),
				"drift, 2 changed (files changed, in no lockfile): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n" + noParse},
			{"one that was broken", base.with(broken), base.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, LOCK\nroutine (no code changed): npm b 1.0.0, LOCK\n"},
			{"one that is gone", base, files{name: gone},
				""},
			{"one that is gone, and an edit", base, files{name: gone}.with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n"},
			{"a first one", both, lock("a 1.0.0 1", "b 1.0.0 2").with(edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/index.js\n" +
					"routine (no code changed): npm a 1.0.0, LOCK\nroutine (no code changed): npm b 1.0.0, LOCK\n"},

			{"in the directory above", lock("a 1.0.0 1", "b 1.0.0 2").with(app), lock("a 2.0.0 3", "b 1.0.0 2").with(in("app", unpacked(a, "2.0.0", "a2"))),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"in the directory above, and an edit", lock("a 1.0.0 1", "b 1.0.0 2").with(app), in("app", edit),
				"drift, 1 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: app/node_modules/a/index.js\n"},
			{"a new one nearer than the one that has it", lock("a 1.0.0 1", "b 1.0.0 2").with(app), in("app", lock("a 9.9.9 7").with(unpacked(a, "9.9.9", "edited"))),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: FILES(app/node_modules/a)\nroutine (no code changed): npm a 9.9.9, app/LOCK\n"},
			{"an upgrade of what one above has too", in("app", base).with(lock("a 1.0.0 1")), in("app", upgrade),
				"changed, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, app/node_modules/a: FILES(app/node_modules/a)\n"},
			{"an upgrade of what one above has too, in that one", in("app", base).with(lock("a 1.0.0 1")), lock("a 2.0.0 3").with(in("app", unpacked(a, "2.0.0", "a2"))),
				"drift, 2 changed (files changed, same version): npm a 1.0.0, app/node_modules/a: FILES(app/node_modules/a)\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
			{"none above", in("app", base).with(in("lib", both)), in("lib", edit),
				"drift, 1 changed (files changed, in no lockfile): npm a, lib/node_modules/a: lib/node_modules/a/index.js\n"},
		}
		for i := range rows {
			rows[i].want = strings.ReplaceAll(rows[i].want, "OTHER", other.lock)
		}
		return rows
	})
}

// TestStores: bun and pnpm can keep each version of each package in a folder of its own, and link them. The entry of a package that others depend on has
// links to those of what it needs.
func TestStores(t *testing.T) {
	for _, tool := range []struct {
		lock, store string
		write       func(...string) string
	}{{"pnpm-lock.yaml", "node_modules/.pnpm/", pnpmLock}, {"bun.lock", "node_modules/.bun/", bunLock}} {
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
		upgrade := lock("a 2.0.0 3", "b 1.0.0 2").with(pack("a@2.0.0", "a2"), needs("b@1.0.0", "a", "a@2.0.0"), ties(tool.store+"node_modules/a", "../a@2.0.0/node_modules/a"))
		t.Run(tool.lock, func(t *testing.T) {
			for _, r := range []row{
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
					"new, 1 added (new code): npm .pnpm, node_modules/.pnpm: STORE/a@1.0.0/x.js\n"},
				{"a file in the node_modules/ of an entry", base, files{tool.store + "a@1.0.0/node_modules/x.js": "x"},
					"drift, 1 added (files changed, in no lockfile): npm x.js, STORE/a@1.0.0/node_modules/x.js: STORE/a@1.0.0/node_modules/x.js\n"},

				{"a link to another version", two, needs("b@1.0.0", "a", "a@2.0.0"),
					"changed, 1 changed (only links to it changed): npm a 2.0.0, STORE/a@2.0.0/node_modules/a: STORE/b@1.0.0/node_modules/a\n"},
				{"a new link of the project's", base, direct("a", "a@1.0.0"),
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: node_modules/a\n"},
				{"a link that is gone", base, files{"node_modules/b": gone},
					"routine, 1 deleted (only links to it changed): npm b 1.0.0, STORE/b@1.0.0/node_modules/b\n"},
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
					"drift, 2 deleted (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: FILES(STORE/a@1.0.0/node_modules/a)\n" +
						"drift, 3 added (files changed, in no lockfile): npm a, STORE/a@3.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a FILES(STORE/a@3.0.0/node_modules/a)\n"},
				{"a link in the place of a package, to the project", base.with(unpacked("packages/a", "1.0.0", "x")), pack("a@1.0.0", "").removed().with(ties(in("a@1.0.0"), "../../../../packages/a")),
					"drift, 1 added, 2 deleted (files changed, same version): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/a@1.0.0/node_modules/a FILES(STORE/a@1.0.0/node_modules/a)\n"},

				{"a command in an entry", base.with(files{in("a@1.0.0") + "/package.json": `{"name": "a", "version": "1.0.0", "bin": "index.js"}`}), files{tool.store + "b@1.0.0/node_modules/.bin/a": link + "../../../a@1.0.0/node_modules/a/index.js"},
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/.bin/a\n"},
				{"a command by way of a link", base.with(files{in("a@1.0.0") + "/package.json": `{"name": "a", "version": "1.0.0", "bin": "index.js"}`}), files{tool.store + "b@1.0.0/node_modules/.bin/a": link + "../a/index.js"},
					"changed, 1 added (only links to it changed): npm a 1.0.0, STORE/a@1.0.0/node_modules/a: STORE/b@1.0.0/node_modules/.bin/a\n"},
			} {
				r.want = strings.ReplaceAll(strings.ReplaceAll(r.want, "LOCK", tool.lock), "STORE/", tool.store)
				r.check(t, "")
			}
		})
	}
}
