package depdiff

import (
	"fmt"
	"strings"
	"testing"
)

// TestJSCopies: a package that the base has in this version has to have the same files in a new folder, also if a new pin is for it (#1068).
func TestJSCopies(t *testing.T) {
	const a, b, c, alias, d = "node_modules/a", "node_modules/b", "node_modules/c", "node_modules/my-a", "node_modules/b/node_modules/a"
	eachTool(t, func(tool string, lock func(...string) files) []row {
		other := jsTools[0]
		if other.lock == tool {
			other = jsTools[1]
		}
		beside := files{other.lock: other.write("a 1.0.0 1", "b 1.0.0 2")}
		both := unpacked(a, "1.0.0", "a").with(unpacked(b, "1.0.0", "b"))
		base, edited := lock("a 1.0.0 1", "b 1.0.0 2").with(both), unpacked(d, "1.0.0", "edited")
		in := func(w files) files { return under("packages/p", w) }
		drift := func(name, at string) string {
			return "drift, 2 added (files changed, same version): npm " + name + ", " + at + ": FILES(" + at + ")\n"
		}
		oddD, oddP := drift("a 1.0.0", d), drift("a 1.0.0", "packages/p/node_modules/a")

		aliased := lock(myA(tool, "1.0.0", '1')).with(asA(alias, "1.0.0", "a"))
		withB := lock("b 1.0.0 2", myA(tool, "1.0.0", '1')).with(asA(alias, "1.0.0", "a"), unpacked(b, "1.0.0", "b"))
		withA, two := lock("a 1.0.0 1", myA(tool, "1.0.0", '1')), lock("a 1.0.0 1", "b 1.0.0 2", myA(tool, "1.0.0", '1'))
		unlisted, inB := "drift, 2 added (files changed, in no lockfile): npm a, node_modules/a: FILES(node_modules/a)\n", drift("b 1.0.0", b)
		inB = strings.Replace(inB, "FILES("+b+")", "FILES("+d+")", 1)
		if tool == "pnpm-lock.yaml" { // it has one entry for both names
			withA, two = lock(myA(tool, "1.0.0", '1')), lock("b 1.0.0 2", myA(tool, "1.0.0", '1'))
			unlisted, inB = drift("a 1.0.0", a), oddD
		}

		second := "anomaly, 2 added (other source): npm a 1.0.0 to 1.0.0 => https://e.example/a.tgz, " + d + ": FILES(" + d + ")\n"
		const out, ofMirror = ".next/standalone/node_modules/a", "a 1.0.0 => https://mirror.example"
		byAddress, other1, text := "a 1.0.0 => https://e.example/a.tgz", "a 1.0.0", "changed (same pins, other text): npm LOCK, LOCK\n"
		copied := func(name string) string {
			return "changed, 2 added (same files as another copy of it): npm " + name + ", " + d + ": FILES(" + d + ")\n"
		}
		moved, registry := copied(ofMirror)+text, copied("a 1.0.0")+text
		beside1 := "anomaly, 2 added (other source): npm " + byAddress + " to 1.0.0, " + d + ": FILES(" + d + ")\n"
		switch tool {
		case "bun.lock": // it has no version for that one, and a human sees where the code comes from
			second = "new, 2 added (new code): npm a => https://e.example/a.tgz, " + d + ": FILES(" + d + ")\n"
			byAddress, moved, registry = "a => https://e.example/a.tgz", text+copied(ofMirror), text+copied("a 1.0.0")
			beside1 = "new, 2 added (new code): npm a 1.0.0, " + d + ": FILES(" + d + ")\n"
		case "yarn.lock":
			other1 = ofMirror // the pin of pnpm comes first
		}
		npms := func(at string) string {
			return fmt.Sprintf(`%q: {"version": "1.0.0", "resolved": "https://e.example/a.tgz", "integrity": "sha512-%s"}`, at, digest('9', 64))
		}
		isNPMs := files{"package-lock.json": npm(npms(a), b+" 1.0.0 50")}.with(both)
		toNPM := files{tool: gone, "package-lock.json": npm(`"": {"name": "app", "dependencies": {"a": "https://e.example/a.tgz"}}`, npms(a), b+" 1.0.0 50", npms(d))}
		rows := []row{
			{"one that says v1.0.0", base, unpacked(d, "v1.0.0", "edited"), oddD},
			{"one that says 1.0.0+x", base, unpacked(d, "1.0.0+x", "edited"), oddD},
			{"one that says =1.0.0", base, unpacked(d, "=1.0.0", "edited"), oddD},
			{"one that says 1.0.0 after a blank", base, unpacked(d, " 1.0.0", "edited"), oddD},
			{"one of two that differ", base.with(unpacked(d, "1.0.0", "other"), unpacked(c, "1.0.0", "c")), unpacked(c+"/"+a, "1.0.0", "a"),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/c/node_modules/a: FILES(node_modules/c/node_modules/a)\n"},
			{"with another version of what is in it", lock("a 1.0.0 1", "b 1.0.0 2", "z 1.0.0 3", "z 1.1.0 4").with(both, unpacked(a+"/node_modules/z", "1.0.0", "z")), unpacked(d, "1.0.0", "a").with(unpacked(d+"/node_modules/z", "1.1.0", "z11")),
				"new, 2 added (new code): npm z 1.1.0, node_modules/b/node_modules/a/node_modules/z: FILES(node_modules/b/node_modules/a/node_modules/z)\n" +
					"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},

			{"with a lockfile of its own", base, in(lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"))),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, packages/p/node_modules/a: FILES(packages/p/node_modules/a)\n"},
			{"with a lockfile of its own, and an edit", base, in(lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "edited"))), oddP},
			{"with a lockfile of its own that has another hash", base, in(lock("a 1.0.0 9").with(unpacked(a, "1.0.0", "edited"))), oddP},
			{"with a lockfile of its own that has another hash, and it says v1.0.0", base, in(lock("a 1.0.0 9").with(unpacked(a, "v1.0.0", "edited"))), oddP},
			{"with a lockfile of npm's that has another version", base, in(files{"package-lock.json": npm(a + " 2.0.0 51")}.with(unpacked(a, "1.0.0", "edited"))),
				"drift, 2 added (files changed, same version): npm a 2.0.0, packages/p/node_modules/a: FILES(packages/p/node_modules/a)\n"},
			{"with a first pin", lock("b 1.0.0 2").with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(d, "1.0.0", "a")),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"with a first pin, and an edit", lock("b 1.0.0 2").with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(edited), oddD},
			{"with a pin of another source, and an edit", base, lock("a 1.0.0 1", "b 1.0.0 2", otherA[tool]).with(edited), second},
			{"with another address and the same hash", base, lock(mirrored(tool, "a", "1.0.0", '1'), "b 1.0.0 2").with(unpacked(d, "1.0.0", "a")), moved},
			{"with another address and the same hash, and an edit", base, lock(mirrored(tool, "a", "1.0.0", '1'), "b 1.0.0 2").with(edited), drift(ofMirror, d) + text},
			{"a second lockfile has another address, and an edit", base, files{other.lock: other.write(mirrored(other.lock, "a", "1.0.0", '1'))}.with(edited),
				drift(other1, d) + "routine (same pins): npm " + other.lock + ", " + other.lock + "\n"},
			{"another tool, and an edit", base, beside.with(files{tool: gone}, edited), oddD + "routine (same pins): npm " + other.lock + ", " + other.lock + "\n"},
			{"from npm, and an edit", files{"package-lock.json": npm(a+" 1.0.0 49", b+" 1.0.0 50")}.with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(files{"package-lock.json": gone}, edited),
				oddD + "routine (same pins): npm LOCK, LOCK\n"},

			{"from npm, from an address of its own", isNPMs, lock(otherA[tool], "b 1.0.0 2").with(files{"package-lock.json": gone}, unpacked(d, "1.0.0", "a")),
				copied(byAddress) + "routine (same pins): npm LOCK, LOCK\n"},
			{"from npm, from an address of its own, and an edit", isNPMs, lock(otherA[tool], "b 1.0.0 2").with(files{"package-lock.json": gone}, edited),
				drift(byAddress, d) + "routine (same pins): npm LOCK, LOCK\n"},
			{"to npm, from an address of its own", lock(otherA[tool], "b 1.0.0 2").with(both), toNPM.with(unpacked(d, "1.0.0", "a")),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0 => https://e.example/a.tgz, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n" +
					"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"to npm, from an address of its own, and an edit", lock(otherA[tool], "b 1.0.0 2").with(both), toNPM.with(edited),
				"drift, 2 added (files changed, same version): npm a 1.0.0 => https://e.example/a.tgz, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n" +
					"routine (same pins): npm package-lock.json, package-lock.json\n"},
			{"from npm, whose lockfile has a newer one than the folder", files{"package-lock.json": npm(a+" 2.0.0 51", b+" 1.0.0 50")}.with(both), lock("a 2.0.0 3", "b 1.0.0 2").with(files{"package-lock.json": gone}, unpacked(d, "2.0.0", "a2")),
				"new, 2 added (new code): npm a 2.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n" +
					"routine (same pins): npm LOCK, LOCK\n"},

			{"to the registry, from an address of its own", lock(otherA[tool], "b 1.0.0 2").with(both), lock("a 1.0.0 9", "b 1.0.0 2").with(unpacked(d, "1.0.0", "a")), registry},
			{"to the registry, from an address of its own, and an edit", lock(otherA[tool], "b 1.0.0 2").with(both), lock("a 1.0.0 9", "b 1.0.0 2").with(edited), oddD + text},
			{"the registry's, beside one from an address of its own", lock(otherA[tool], "b 1.0.0 2").with(both), lock("a 1.0.0 1", otherA[tool], "b 1.0.0 2").with(edited), beside1},
			{"another address and the same hash, with a build in the version, and an edit", lock("a 1.0.0+x 1", "b 1.0.0 2").with(unpacked(a, "1.0.0+x", "a"), unpacked(b, "1.0.0", "b")),
				lock(mirrored(tool, "a", "1.0.0+x", '1'), "b 1.0.0 2").with(unpacked(d, "1.0.0+x", "edited")), drift("a 1.0.0+x => https://mirror.example", d) + text},

			{"the first install after an old build", lock("a 1.0.0 1").with(unpacked(out, "1.0.0", "less")), unpacked(a, "1.0.0", "a"),
				"new, 2 added (new code): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"one that only an old build has", lock("a 1.1.0 3", "b 1.0.0 2").with(unpacked(a, "1.1.0", "a11"), unpacked(b, "1.0.0", "b"), unpacked(out, "1.0.0", "less")), lock("a 1.1.0 3", "a 1.0.0 1", "b 1.0.0 2").with(unpacked(d, "1.0.0", "a")),
				"new, 2 added (new code): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},

			{"by another name", base, two.with(asA(alias, "1.0.0", "a")),
				"changed, 2 added (same files as another copy of it): npm my-a 1.0.0 => npm:a, node_modules/my-a: FILES(node_modules/my-a)\n"},
			{"by another name, and an edit", base, two.with(asA(alias, "1.0.0", "edited")), drift("my-a 1.0.0 => npm:a", alias)},
			{"by its own name", aliased, withA.with(unpacked(a, "1.0.0", "a")),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/a: FILES(node_modules/a)\n"},
			{"by its own name, and an edit", aliased, withA.with(unpacked(a, "1.0.0", "edited")), drift("a 1.0.0", a)},
			{"by its own name, that no lockfile has", aliased, unpacked(a, "1.0.0", "edited"), unlisted},
			{"by its own name, that no lockfile has, in another package", withB, edited, inB},
			{"by a name that no lockfile has", aliased, asA("node_modules/q", "1.0.0", "a"), "drift, 2 added (files changed, in no lockfile): npm q, node_modules/q: FILES(node_modules/q)\n"},
		}

		const g, w, commit = "node_modules/g", "node_modules/w", "abababababababababababababababababababab"
		const inBuild = ".next/standalone/node_modules/g"
		inOf := func(at string) string { return b + "/" + at }
		git := lock(gitG[tool](commit), "b 1.0.0 2").with(unpacked(g, "1.0.0", "g"), unpacked(b, "1.0.0", "b"))
		others := git.with(files{tool: gone, other.lock: other.write(gitG[other.lock](commit), "b 1.0.0 2")})
		delete(others, tool)
		another, of := "g 1.0.0 6", " => git+https://e.example/g.git#"+commit
		its, others1, newPin := "g 1.0.0"+of, "g 1.0.0"+of, "anomaly (other source): npm g 1.0.0"+of+" to 1.0.0, LOCK\n"
		if tool == "bun.lock" { // it has each name once, and no version for one from git
			its, newPin = "g"+of, "routine (no code changed): npm g 1.0.0, LOCK\n"
			another = "    \"b/g\": [\"g@1.0.0\", \"\", {}, \"sha512-" + digest('6', 64) + "\"],\n\n"
		}
		rows = append(rows,
			row{"one from git", git, unpacked(inOf(g), "1.0.0", "g"), strings.ReplaceAll(copied(its), d, inOf(g))},
			row{"one from git, and an edit", git, unpacked(inOf(g), "1.0.0", "edited"), drift(its, inOf(g))},
			row{"one from git that says another version", git, unpacked(inOf(g), "9.9.9", "edited"), drift(its, inOf(g))},
			row{"one from git that says another version in its place", git, unpacked(g, "9.9.9", "edited"),
				"drift, 2 changed (files changed, same version): npm " + its + ", node_modules/g: FILES(node_modules/g)\n"},
			row{"one from git that only a build has, and that says another version in its place", git.with(unpacked(g, "", "").removed(), unpacked(inBuild, "1.0.0", "g")), unpacked(inBuild, "9.9.9", "edited"),
				"drift, 2 changed (files changed, same version): npm " + its + ", " + inBuild + ": FILES(" + inBuild + ")\n"},
			row{"one from git, from another tool", others, git.with(files{other.lock: gone}, unpacked(inOf(g), "1.0.0", "g")),
				strings.ReplaceAll(copied(its), d, inOf(g)) + "routine (same pins): npm LOCK, LOCK\n"},
			row{"one from git, to another tool", git, others.with(files{tool: gone}, unpacked(inOf(g), "1.0.0", "g")),
				strings.ReplaceAll(copied(others1), d, inOf(g)) + "routine (same pins): npm " + other.lock + ", " + other.lock + "\n"},
			row{"one from git, from another tool, and an edit", others, git.with(files{other.lock: gone}, unpacked(inOf(g), "1.0.0", "edited")),
				drift(its, inOf(g)) + "routine (same pins): npm LOCK, LOCK\n"},
			row{"one from git, to another tool, and an edit", git, others.with(files{tool: gone}, unpacked(inOf(g), "1.0.0", "edited")),
				drift(others1, inOf(g)) + "routine (same pins): npm " + other.lock + ", " + other.lock + "\n"},
			row{"one from git, beside a new pin of its version, and an edit in its place", git, lock(gitG[tool](commit), another, "b 1.0.0 2").with(files{g + "/index.js": "edited"}),
				"drift, 1 changed (files changed, same version): npm " + its + ", node_modules/g: node_modules/g/index.js\n" + newPin},
			row{"a new one without a package.json, in npm's lockfile", base.with(files{"package-lock.json": npm(a+" 1.0.0 49", b+" 1.0.0 50")}),
				files{"package-lock.json": npm(a+" 1.0.0 49", b+" 1.0.0 50", g+" 1.0.0 51"), g + "/index.js": "g"},
				"new, 1 added (new code): npm g 1.0.0, node_modules/g: node_modules/g/index.js\n"})
		project := files{"packages/w/package.json": `{"name": "w", "version": "2.0.0"}`, "packages/w/index.js": "w", w: link + "../packages/w"}
		switch tool { // a pin without a version doesn't say what the version in a package.json has to be
		case "bun.lock":
			nested := func(pin string) string {
				return "    \"b/g\": [\"" + pin + "\", \"\", {}, \"sha512-" + digest('5', 64) + "\"],\n\n"
			}
			mine := lock("    \"w\": [\"w@workspace:packages/w\"],\n\n", "b 1.0.0 2").with(project, unpacked(b, "1.0.0", "b"))
			rows = append(rows,
				row{"one from git, in the place of one with its version", lock(gitG[tool](commit), "b 1.0.0 2", nested("g@1.0.0")).with(unpacked(g, "1.0.0", "g"), unpacked(b, "1.0.0", "b"), unpacked(inOf(g), "1.0.0", "other")),
					lock("g 2.0.0 6", "b 1.0.0 2", strings.Replace(gitG[tool](commit), `"g"`, `"b/g"`, 1)).with(unpacked(g, "2.0.0", "g2"), unpacked(inOf(g), "1.0.0", "g")),
					"changed, 1 changed (new version, changed code): npm g 1.0.0 to => git+https://e.example/g.git#" + commit + ", " + inOf(g) + ": " + inOf(g) + "/index.js\n" +
						"changed, 2 changed (new version, changed code): npm g 1.0.0 to 2.0.0, node_modules/g: FILES(node_modules/g)\n"},
				row{"one from git moves for a newer one", git, lock("g 2.0.0 6", "b 1.0.0 2", strings.Replace(gitG[tool](commit), `"g"`, `"b/g"`, 1)).with(unpacked(g, "2.0.0", "g2"), unpacked(inOf(g), "1.0.0", "g")),
					"changed, 2 added (same files as another copy of it): npm g => git+https://e.example/g.git#" + commit + ", " + inOf(g) + ": FILES(" + inOf(g) + ")\n" +
						"changed, 2 changed (new version, changed code): npm g => git+https://e.example/g.git#" + commit + " to 2.0.0, node_modules/g: FILES(node_modules/g)\n"},
				row{"another hash at the same address, from another tool", files{other.lock: other.write(otherA[other.lock], "b 1.0.0 2")}.with(both),
					lock(strings.ReplaceAll(otherA[tool], digest('9', 64), digest('8', 64)), "b 1.0.0 2").with(files{other.lock: gone}, unpacked(a, "2.0.0", "a2")),
					"drift, 2 changed (files changed, same version): npm a 1.0.0 => https://e.example/a.tgz to => https://e.example/a.tgz, node_modules/a: FILES(node_modules/a)\n"},
				row{"one of the project's", mine, unpacked(inOf(w), "9.9.9", "edited"), drift("w => file:packages/w", inOf(w))},
				row{"one from another folder", lock("    \"w\": [\"w@file:packages/w\", {}],\n\n", "b 1.0.0 2").with(unpacked(w, "2.0.0", "w"), unpacked(b, "1.0.0", "b")),
					lock("    \"w\": [\"w@file:packages/w\", {}],\n\n", "b 1.0.0 2", "    \"b/w\": [\"w@file:packages/v\", {}],\n\n").with(unpacked(inOf(w), "2.0.0", "v")),
					"new, 2 added (new code): npm w => file:packages/v, " + inOf(w) + ": FILES(" + inOf(w) + ")\n"},
				row{"one of a project's in a directory", under("sub", mine), under("sub", unpacked(inOf(w), "9.9.9", "edited")), drift("w => file:packages/w", "sub/"+inOf(w))})
		case "pnpm-lock.yaml":
			folder := lock("\n  w@file:packages/w:\n    resolution: {directory: packages/w, type: directory}\n", "b 1.0.0 2").with(files{"packages/w/package.json": project["packages/w/package.json"]}, unpacked(w, "2.0.0", "w"), unpacked(b, "1.0.0", "b"))
			rows = append(rows,
				row{"one from a folder", folder, unpacked(inOf(w), "2.0.0", "w"),
					"changed, 2 added (same files as another copy of it): npm w => file:packages/w, " + inOf(w) + ": FILES(" + inOf(w) + ")\n"},
				row{"one from a folder that says another version", folder, unpacked(inOf(w), "9.9.9", "edited"), drift("w => file:packages/w", inOf(w))},
				row{"the first one from a folder", folder.with(unpacked(w, "", "").removed()), unpacked(w, "2.0.0", "w"),
					"new, 2 added (new code): npm w => file:packages/w, node_modules/w: FILES(node_modules/w)\n"})
		case "yarn.lock":
			asks := lock("b 1.0.0 2", asksForW("c", "1.0.0", '3', "^2.0.0")).with(project, unpacked(b, "1.0.0", "b"), unpacked("node_modules/c", "1.0.0", "c"))
			rows = append(rows, row{"one of the project's, which c needs", asks, unpacked(inOf(w), "9.9.9", "edited"), strings.Replace(drift("b 1.0.0", b), "FILES("+b+")", "FILES("+inOf(w)+")", 1)})
		}
		return rows
	})
}

// asksForW is the entry of a yarn.lock for a package that needs w in this range.
func asksForW(name, version string, hash byte, ask string) string {
	return fmt.Sprintf("\n%[1]s@^1.0.0:\n  version %[2]q\n  resolved \"https://registry.yarnpkg.com/%[1]s/-/%[1]s-%[2]s.tgz\"\n  integrity sha512-%[3]s\n  dependencies:\n    w %[4]q\n", name, version, digest(hash, 64), ask)
}

// TestJSArchives: what a package has in its archive comes and goes with it, whatever the project has of the same names.
func TestJSArchives(t *testing.T) {
	const a, z, az, deep = "node_modules/a", "node_modules/z", "node_modules/a/node_modules/z", "node_modules/a/dist/node_modules/z"
	const b, m, mz, bz = "node_modules/b", "node_modules/a/node_modules/m", "node_modules/a/node_modules/m/node_modules/z", "node_modules/b/node_modules/z"
	brings := func(version, text string) files { // a with a z in its archive
		return files{a + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q, "bundleDependencies": ["z"]}`, version), a + "/index.js": text}
	}
	eachTool(t, func(tool string, lock func(...string) files) []row {
		base := lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z"), unpacked(z, "1.0.0", "z"))
		newer := lock("a 2.0.0 3", "z 1.0.0 2").with(brings("2.0.0", "a2"), unpacked(az, "1.1.0", "z11"))
		upgraded := "changed, 4 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js FILES(" + az + ") node_modules/a/package.json\n"
		first := "new, 4 added (new code): npm a 1.0.0, node_modules/a: node_modules/a/index.js FILES(" + az + ") node_modules/a/package.json\n"
		one := lock("z 1.0.0 2").with(unpacked(z, "1.0.0", "z"), files{z + "/README.md": "z"})
		here := brings("1.0.0", "a").with(withBin(az, "1.0.0", `"index.js"`), files{az + "/index.js": "z"}, unpacked(z, "2.0.0", "z2"))
		npms := here.with(files{"package-lock.json": npm("node_modules/a 1.0.0 49", `"node_modules/a/node_modules/z": {"version": "1.0.0", "inBundle": true}`, "node_modules/z 2.0.0 50")})
		own, linked := lock("a 1.0.0 1", "z 2.0.0 2"), files{a + "/node_modules/.bin/z": link + "../z/index.js"}
		fromNPM, toNPM := own.with(files{"package-lock.json": gone}), own.removed().with(npms)
		same, tied := "routine (same pins): npm LOCK, LOCK\n", "routine, 1 deleted (only links to it changed): npm z 1.0.0 => bundled, "+az+"\n"
		both := tied + same
		if tool == "bun.lock" { // it comes before node_modules/
			both = same + tied
		}
		dist := lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked(deep, "1.0.0", "z"), unpacked(z, "1.0.0", "z"))

		// an a with an m in its archive, which has this for its "dependencies"
		withM := func(version, text, needs string) files {
			return files{a + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q, "bundledDependencies": ["m"]}`, version), a + "/index.js": text,
				m + "/package.json": fmt.Sprintf(`{"name": "m", "version": "1.0.0", "dependencies": {%s}}`, needs), m + "/index.js": "m of " + text}
		}
		const needsZ = `"z": "^1.0.0"`
		all := func(version, text string) files { // it says that all that it needs is in it
			return files{a + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q, "dependencies": {%s}, "bundleDependencies": true}`, version, needsZ), a + "/index.js": text}
		}
		full := unpacked(z, "1.0.0", "z").with(files{z + "/README.md": "z"})
		below := lock("a 1.0.0 1", "z 1.0.0 2").with(withM("1.0.0", "a", needsZ), unpacked(mz, "1.0.0", "z"))
		inA := lock("a 1.0.0 1", "z 1.0.0 2").with(withM("1.0.0", "a", needsZ), unpacked(az, "1.0.0", "z"), full)
		chain := lock("a 1.0.0 1", "n 1.0.0 6", "z 1.0.0 2").with(withM("1.0.0", "a", `"n": "^1.0.0"`), unpacked(az, "1.0.0", "z"),
			files{a + "/node_modules/n/package.json": `{"name": "n", "version": "1.0.0", "dependencies": {"z": "^1.0.0"}}`, a + "/node_modules/n/index.js": "n"})
		scoped := func(version, text, its string) files {
			return files{a + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q, "bundleDependencies": ["@s/z"]}`, version), a + "/index.js": text}.with(unpacked(a+"/node_modules/@s/z", "1.0.0", its))
		}
		beside := lock("a 1.0.0 1", "b 1.0.0 3", "z 1.0.0 2", "z 2.0.0 4").with(withM("1.0.0", "a", ""), unpacked(az, "1.0.0", "z"), unpacked(z, "2.0.0", "z2"), unpacked(b, "1.0.0", "b"))
		rows := []row{
			{"an upgrade", base, newer, upgraded},
			{"an upgrade, and the project's goes", base, newer.with(lock("a 2.0.0 3"), unpacked(z, "", "").removed()), upgraded + "routine, 2 deleted (removed): npm z 1.0.0, node_modules/z\n"},
			{"an upgrade, and the project has none installed", base.with(unpacked(z, "", "").removed()), newer, upgraded},
			{"an upgrade that is the first one with it", base.with(unpacked(a, "1.0.0", "a"), unpacked(az, "", "").removed()), newer.with(unpacked(az, "1.0.0", "less")),
				"changed, 2 added, 2 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js FILES(" + az + ") node_modules/a/package.json\n"},
			{"an upgrade that is the first one without it", base, lock("a 2.0.0 3", "z 1.0.0 2", "z 1.1.0 4").with(unpacked(a, "2.0.0", "a2"), unpacked(az, "1.1.0", "z11")), upgraded},
			{"an upgrade without a package.json before", base.with(files{a + "/package.json": gone}), newer, strings.Replace(upgraded, "4 changed", "1 added, 3 changed", 1)},
			{"a new one", one, lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z")), first},
			{"a new one with less files in it", one, lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "less")), first},
			{"the project gets the same one", lock("a 1.0.0 1").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "less")), lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(z, "1.0.0", "z")),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
			{"the project installs its own", lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "less")), unpacked(z, "1.0.0", "z"),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
			{"the project gets one that a has, and doesn't name", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"), unpacked(az, "1.0.0", "less")), lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(z, "1.0.0", "z")),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
			{"an upgrade, and another hash for the project's", base, newer.with(lock("a 2.0.0 3", "z 1.0.0 9"), unpacked(az, "1.0.0", "less")),
				"anomaly (same version, other hash): npm z 1.0.0, LOCK\n" +
					"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/z/index.js node_modules/a/package.json\n"},
			{"a second copy", base.with(files{az + "/x.js": "x"}), under("node_modules/b", brings("1.0.0", "a").with(unpacked(az, "1.0.0", "z"), files{az + "/x.js": "x"})),
				"changed, 5 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: node_modules/b/node_modules/a/index.js FILES(node_modules/b/node_modules/a/node_modules/z) node_modules/b/node_modules/a/node_modules/z/x.js node_modules/b/node_modules/a/package.json\n"},
			{"a second copy with less files in it", base.with(files{az + "/x.js": "x"}), under("node_modules/b", brings("1.0.0", "a").with(unpacked(az, "1.0.0", "z"))),
				"drift, 4 added (files changed, same version): npm a 1.0.0, node_modules/b/node_modules/a: node_modules/b/node_modules/a/index.js FILES(node_modules/b/node_modules/a/node_modules/z) node_modules/b/node_modules/a/package.json\n"},
			{"an edit", base, files{az + "/index.js": "edited"}, "drift, 1 changed (files changed, same version): npm z 1.0.0, " + az + ": " + az + "/index.js\n"},
			{"an edit that says another version", base, unpacked(az, "1.1.0", "edited"), "drift, 2 changed (files changed, same version): npm z 1.0.0, " + az + ": FILES(" + az + ")\n"},
			{"an edit beside one that says v1.0.0", base, files{a + "/package.json": brings("v1.0.0", "a")[a+"/package.json"], az + "/index.js": "edited"},
				"drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: node_modules/a/package.json\n" +
					"drift, 1 changed (files changed, same version): npm z 1.0.0, node_modules/a/node_modules/z: node_modules/a/node_modules/z/index.js\n"},
			{"a first pin, and an edit that says v1.0.0", lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"), unpacked(az, "1.0.0", "z")), lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(az, "v1.0.0", "edited")),
				"drift, 2 changed (files changed, same version): npm z 1.0.0, node_modules/a/node_modules/z: FILES(node_modules/a/node_modules/z)\n" +
					"routine (no code changed): npm z 1.0.0, LOCK\n"},

			{"a new one, with one in what is in it", one, lock("a 1.0.0 1", "z 1.0.0 2").with(withM("1.0.0", "a", needsZ), unpacked(mz, "1.0.0", "z")),
				"new, 6 added (new code): npm a 1.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/m/index.js FILES(node_modules/a/node_modules/m/node_modules/z) node_modules/a/node_modules/m/package.json node_modules/a/package.json\n"},
			{"an upgrade, with one in what is in it", below.with(full), lock("a 2.0.0 5", "z 1.0.0 2").with(withM("2.0.0", "a2", needsZ), unpacked(mz, "1.0.0", "less")),
				"changed, 4 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/m/index.js node_modules/a/node_modules/m/node_modules/z/index.js node_modules/a/package.json\n"},
			{"the project installs one that is in what is in it", below, full,
				"new, 3 added (new code): npm z 1.0.0, node_modules/z: node_modules/z/README.md FILES(node_modules/z)\n"},
			{"an upgrade, with what that one needs", inA, lock("a 2.0.0 5", "z 1.0.0 2").with(withM("2.0.0", "a2", needsZ), unpacked(az, "1.0.0", "less")),
				"changed, 4 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/m/index.js node_modules/a/node_modules/z/index.js node_modules/a/package.json\n"},
			{"an upgrade, with what that one's need needs", chain.with(full), lock("a 2.0.0 5", "n 1.0.0 6", "z 1.0.0 2").with(withM("2.0.0", "a2", `"n": "^1.0.0"`), unpacked(az, "1.0.0", "less")),
				"changed, 4 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js " + m + "/index.js " + az + "/index.js node_modules/a/package.json\n"},
			{"an upgrade, with one of a scope in it", scoped("1.0.0", "a", "z").with(lock("a 1.0.0 1", "@s/z 1.0.0 2")), scoped("2.0.0", "a2", "less").with(lock("a 2.0.0 5", "@s/z 1.0.0 2")),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/@s/z/index.js node_modules/a/package.json\n"},
			{"it goes, and the project installs its own", lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "less")),
				lock("z 1.0.0 2").with(brings("", "").removed(), unpacked(az, "", "").removed(), full),
				"new, 3 added (new code): npm z 1.0.0, node_modules/z: node_modules/z/README.md FILES(node_modules/z)\n" +
					"routine, 2 deleted (removed): npm a 1.0.0, node_modules/a\nroutine, 2 deleted (removed): npm z 1.0.0, " + az + "\n"},
			{"an upgrade of one that has all", lock("a 1.0.0 1", "z 1.0.0 2").with(all("1.0.0", "a"), unpacked(az, "1.0.0", "z"), full), lock("a 2.0.0 5", "z 1.0.0 2").with(all("2.0.0", "a2"), unpacked(az, "1.0.0", "less")),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/z/index.js node_modules/a/package.json\n"},
			{"an upgrade, and an edit in one that a tool put beside it", beside, lock("a 2.0.0 5", "b 1.0.0 3", "z 1.0.0 2", "z 2.0.0 4").with(withM("2.0.0", "a2", ""), files{az + "/index.js": "edited"}),
				"drift, 1 changed (files changed, same version): npm z 1.0.0, node_modules/a/node_modules/z: node_modules/a/node_modules/z/index.js\n" +
					"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/m/index.js node_modules/a/package.json\n"},
			{"another package gets the one that a tool put beside it", beside, unpacked(bz, "1.0.0", "z"),
				"changed, 2 added (same files as another copy of it): npm z 1.0.0, node_modules/b/node_modules/z: FILES(node_modules/b/node_modules/z)\n"},
			{"another package gets the one that a tool put beside it, with an edit", beside, unpacked(bz, "1.0.0", "edited"),
				"drift, 2 added (files changed, same version): npm z 1.0.0, node_modules/b/node_modules/z: FILES(node_modules/b/node_modules/z)\n"},
			{"it moves, and the one that a tool put beside it too", beside, lock("a 1.0.0 1", "a 2.0.0 5", "b 1.0.0 3", "z 1.0.0 2", "z 2.0.0 4").with(withM("2.0.0", "a2", ""), unpacked(az, "", "").removed(), under(b, withM("1.0.0", "a", "")), unpacked(z, "1.0.0", "z")),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js node_modules/a/node_modules/m/index.js node_modules/a/package.json\n" +
					"changed, 4 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: node_modules/b/node_modules/a/index.js FILES(node_modules/b/node_modules/a/node_modules/m) node_modules/b/node_modules/a/package.json\n" +
					"changed, 2 changed (same files as another copy of it): npm z 2.0.0 to 1.0.0, node_modules/z: FILES(node_modules/z)\n" +
					"routine, 2 deleted (removed): npm z 1.0.0, node_modules/a/node_modules/z\n"},

			{"further down, an upgrade", dist, lock("a 2.0.0 3", "z 1.0.0 2").with(unpacked(a, "2.0.0", "a2"), unpacked(deep, "1.0.0", "less")),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: " + deep + "/index.js FILES(node_modules/a)\n"},
			{"further down, an edit", dist, files{deep + "/index.js": "edited"}, "drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: " + deep + "/index.js\n"},
			{"further down, and the project gets the same one", dist.with(lock("a 1.0.0 1"), unpacked(z, "", "").removed()), lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(z, "1.0.0", "more")),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
			{"further down, and the project installs its own", dist.with(unpacked(z, "", "").removed()), unpacked(z, "1.0.0", "more"),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},

			{"from npm", npms, fromNPM, same},
			{"to npm", own.with(here), toNPM, "changed (bundled, no code changed): npm z 1.0.0 => bundled, package-lock.json\n"},
			{"from npm, which made a link in it", npms.with(linked), fromNPM.with(linked.removed()), both},
			{"to npm, which makes a link in it", own.with(here), toNPM.with(linked),
				"changed, 1 added (only links to it changed): npm z 1.0.0 to 1.0.0 => bundled, " + az + ": " + a + "/node_modules/.bin/z\n"},
			{"from npm, and an edit in it", npms, fromNPM.with(files{az + "/index.js": "edited"}), "drift, 1 changed (files changed, same version): npm z 1.0.0 => bundled, " + az + ": " + az + "/index.js\n" + same},
			{"from npm, and one of its own from the registry", npms, fromNPM.with(lock("a 1.0.0 1", "z 1.0.0 5", "z 2.0.0 2"), files{az + "/README.md": "z"}),
				"changed, 1 added (new version, changed code): npm z 1.0.0 => bundled to 1.0.0, " + az + ": " + az + "/README.md\n"},
			{"to npm, and one of its own no more", lock("a 1.0.0 1", "z 1.0.0 5", "z 2.0.0 2").with(here, files{az + "/README.md": "z"}), toNPM.with(files{az + "/README.md": gone}),
				"changed, 1 deleted (new version, changed code): npm z 1.0.0 to 1.0.0 => bundled, " + az + ": " + az + "/README.md\n"},
		}
		if tool == "bun.lock" { // it has a pin for each of these, which says so
			bundled := func(version string, hash byte) string {
				return fmt.Sprintf("    \"a/z\": [\"z@%s\", \"\", { \"bundled\": true }, \"sha512-%s\"],\n\n", version, digest(hash, 64))
			}
			base := lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.0.0", '5')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z"), unpacked(z, "1.1.0", "z11"))
			then := lock("a 2.0.0 3", "z 1.1.0 2", bundled("1.1.0", '2'))
			apart := lock("a 1.0.0 1", "z 2.0.0 2", strings.Replace(bundled("1.0.0", '5'), "\"bundled\": true", "", 1)) // a/z comes from the registry
			rows = append(rows,
				row{"from npm, with an older version for what is in it", npms, fromNPM.with(lock("a 1.0.0 1", "z 2.0.0 2", bundled("0.9.0", '5'))), "changed (bundled, no code changed): npm z 1.0.0 => bundled to 0.9.0 => bundled, LOCK\n"},
				row{"to npm, with an older version for what is in it", lock("a 1.0.0 1", "z 2.0.0 2", bundled("1.1.0", '5')).with(here), toNPM, "changed (bundled, no code changed): npm z 1.1.0 => bundled to 1.0.0 => bundled, package-lock.json\n"},
				row{"an upgrade of the project's, to the one that is to be in it", base, lock("a 1.0.0 1", "z 1.2.0 7", bundled("1.2.0", '7')).with(unpacked(z, "1.2.0", "z12")),
					"changed (bundled, no code changed): npm z 1.0.0 => bundled to 1.2.0 => bundled, LOCK\nchanged, 2 changed (new version, changed code): npm z 1.1.0 to 1.2.0, node_modules/z: FILES(node_modules/z)\n"},
				row{"one of the project's that is only to be in it", base.with(unpacked(z, "", "").removed()), lock("a 1.0.0 1", bundled("1.2.0", '7')).with(unpacked(z, "1.2.0", "z12")),
					"drift, 2 added (files changed, in no lockfile): npm z, node_modules/z: FILES(node_modules/z)\nchanged (bundled, no code changed): npm z 1.0.0 => bundled to 1.2.0 => bundled, LOCK\nroutine (removed): npm z 1.1.0, LOCK\n"},
				row{"one that is to come in it from now on, and an edit", apart.with(here), lock("a 1.0.0 1", "z 2.0.0 2", bundled("1.0.0", '5')).with(files{az + "/index.js": "edited"}),
					"anomaly, 1 changed (other source): npm z 1.0.0 to 1.0.0 => bundled, " + az + ": " + az + "/index.js\nroutine (removed): npm z 1.0.0, LOCK\n"},
				row{"an upgrade with the one that the project has", base, then.with(brings("2.0.0", "a2"), unpacked(az, "1.1.0", "z11")), upgraded},
				row{"the lockfile alone, with both in other major versions", lock("a 1.0.0 1", "z 1.0.0 2", bundled("2.0.0", '5')).with(brings("1.0.0", "a")), lock("a 1.0.0 1", "z 4.0.0 6", bundled("3.0.0", '7')),
					"changed (bundled, no code changed): npm z 2.0.0 => bundled to 3.0.0 => bundled, LOCK\nroutine (no code changed): npm z 1.0.0 to 4.0.0, LOCK\n"},
				row{"the lockfile of that alone", base, then, "changed (bundled, no code changed): npm z 1.0.0 => bundled to 1.1.0 => bundled, LOCK\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
				row{"a new one with the one that the project has", lock("z 1.1.0 2").with(unpacked(z, "1.1.0", "z11")), lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.1.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.1.0", "z11")), first},
				row{"an edit in one that is in what is in it", lock("a 1.0.0 1", "z 2.0.0 2", bundled("1.0.0", '5'), strings.NewReplacer("a/z", "a/m", "z@", "m@").Replace(bundled("1.0.0", '7'))).with(withM("1.0.0", "a", needsZ), unpacked(mz, "1.0.0", "z"), unpacked(z, "2.0.0", "z2")),
					files{mz + "/index.js": "edited"}, "drift, 1 changed (files changed, same version): npm z 1.0.0 => bundled, " + mz + ": " + mz + "/index.js\n"},
				row{"a new one, with a pin for one in what is in it", one, lock("a 1.0.0 1", "z 1.0.0 2", strings.Replace(bundled("1.0.0", '2'), "a/z", "a/m/z", 1)).with(withM("1.0.0", "a", needsZ), unpacked(mz, "1.0.0", "z")),
					"new, 6 added (new code): npm a 1.0.0, node_modules/a: node_modules/a/index.js " + m + "/index.js FILES(" + mz + ") " + m + "/package.json node_modules/a/package.json\n"},
				row{"the lockfile of a new one alone", lock("z 1.1.0 2").with(unpacked(z, "1.1.0", "z11")), lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.1.0", '2')), "changed (bundled, no code changed): npm z 1.1.0 => bundled, LOCK\nroutine (no code changed): npm a 1.0.0, LOCK\n"},
				row{"another package gets the one that is to be in it, with an edit", lock("a 1.0.0 1", "b 1.0.0 3", "z 1.0.0 2", bundled("1.0.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "less"), unpacked(b, "1.0.0", "b"), full), unpacked(bz, "1.0.0", "edited"),
					"drift, 2 added (files changed, same version): npm z 1.0.0, " + bz + ": FILES(" + bz + ")\n"},
				row{"the lockfile says so of one that isn't, and another package gets it with an edit", lock("a 1.0.0 1", "b 1.0.0 3", "z 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked(b, "1.0.0", "b"), full), lock("a 1.0.0 1", "b 1.0.0 3", "z 1.0.0 2", bundled("1.0.0", '2')).with(unpacked(bz, "1.0.0", "edited")),
					"drift, 2 added (files changed, same version): npm z 1.0.0, " + bz + ": FILES(" + bz + ")\nchanged (bundled, no code changed): npm z 1.0.0 => bundled, LOCK\n"},
				row{"the project gets the one that a has", lock("a 1.0.0 1", bundled("1.0.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z")), lock("a 1.0.0 1", "z 1.0.0 2", bundled("1.0.0", '2')).with(unpacked(z, "1.0.0", "z")),
					"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
				row{"a goes, and the project gets it", lock("a 1.0.0 1", bundled("1.0.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z")), lock("z 1.0.0 2").with(brings("", "").removed(), unpacked(az, "", "").removed(), unpacked(z, "1.0.0", "z")),
					"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\nroutine, 2 deleted (removed): npm a 1.0.0, node_modules/a\nroutine, 2 deleted (removed): npm z 1.0.0 => bundled, " + az + "\n"})
		}
		return rows
	})
}
