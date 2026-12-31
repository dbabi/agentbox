package depdiff

import (
	"fmt"
	"strings"
	"testing"
)

// TestJSCopies: a package that the base has in this version has to have the same files in a new folder, also if a new pin is for it (#1068).
func TestJSCopies(t *testing.T) {
	const a, b, alias, d = "node_modules/a", "node_modules/b", "node_modules/my-a", "node_modules/b/node_modules/a"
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
		if tool == "bun.lock" { // it has no version for that one, and a human sees where the code comes from
			second = "new, 2 added (new code): npm a => https://e.example/a.tgz, " + d + ": FILES(" + d + ")\n"
		}

		rows := []row{
			{"one that says v1.0.0", base, unpacked(d, "v1.0.0", "edited"), oddD},
			{"one that says 1.0.0+x", base, unpacked(d, "1.0.0+x", "edited"), oddD},
			{"one that says =1.0.0", base, unpacked(d, "=1.0.0", "edited"), oddD},
			{"one that says 1.0.0 after a blank", base, unpacked(d, " 1.0.0", "edited"), oddD},

			{"with a lockfile of its own", base, in(lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "a"))),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, packages/p/node_modules/a: FILES(packages/p/node_modules/a)\n"},
			{"with a lockfile of its own, and an edit", base, in(lock("a 1.0.0 1").with(unpacked(a, "1.0.0", "edited"))), oddP},
			{"with a lockfile of its own that has another hash", base, in(lock("a 1.0.0 9").with(unpacked(a, "1.0.0", "edited"))), oddP},
			{"with a first pin", lock("b 1.0.0 2").with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(unpacked(d, "1.0.0", "a")),
				"changed, 2 added (same files as another copy of it): npm a 1.0.0, node_modules/b/node_modules/a: FILES(node_modules/b/node_modules/a)\n"},
			{"with a first pin, and an edit", lock("b 1.0.0 2").with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(edited), oddD},
			{"with a pin of another source, and an edit", base, lock("a 1.0.0 1", "b 1.0.0 2", otherA[tool]).with(edited), second},
			{"another tool, and an edit", base, beside.with(files{tool: gone}, edited), oddD + "routine (same pins): npm " + other.lock + ", " + other.lock + "\n"},
			{"from npm, and an edit", files{"package-lock.json": npm(a+" 1.0.0 49", b+" 1.0.0 50")}.with(both), lock("a 1.0.0 1", "b 1.0.0 2").with(files{"package-lock.json": gone}, edited),
				oddD + "routine (same pins): npm LOCK, LOCK\n"},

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

		const g, w = "node_modules/g", "node_modules/w"
		inOf := func(at string) string { return b + "/" + at }
		project := files{"packages/w/package.json": `{"name": "w", "version": "2.0.0"}`, "packages/w/index.js": "w", w: link + "../packages/w"}
		switch tool { // a pin without a version doesn't say what the version in a package.json has to be
		case "bun.lock":
			const commit = "abababababababababababababababababababab"
			git := lock(gitG[tool](commit), "b 1.0.0 2").with(unpacked(g, "1.0.0", "g"), unpacked(b, "1.0.0", "b"))
			mine := lock("    \"w\": [\"w@workspace:packages/w\"],\n\n", "b 1.0.0 2").with(project, unpacked(b, "1.0.0", "b"))
			rows = append(rows,
				row{"one from git", git, unpacked(inOf(g), "1.0.0", "g"),
					"changed, 2 added (same files as another copy of it): npm g => git+https://e.example/g.git#" + commit + ", " + inOf(g) + ": FILES(" + inOf(g) + ")\n"},
				row{"one from git that says another version", git, unpacked(inOf(g), "9.9.9", "edited"), drift("g => git+https://e.example/g.git#"+commit, inOf(g))},
				row{"one of the project's", mine, unpacked(inOf(w), "9.9.9", "edited"), drift("w => file:packages/w", inOf(w))})
		case "pnpm-lock.yaml":
			folder := lock("\n  w@file:packages/w:\n    resolution: {directory: packages/w, type: directory}\n", "b 1.0.0 2").with(files{"packages/w/package.json": project["packages/w/package.json"]}, unpacked(w, "2.0.0", "w"), unpacked(b, "1.0.0", "b"))
			rows = append(rows,
				row{"one from a folder", folder, unpacked(inOf(w), "2.0.0", "w"),
					"changed, 2 added (same files as another copy of it): npm w => file:packages/w, " + inOf(w) + ": FILES(" + inOf(w) + ")\n"},
				row{"one from a folder that says another version", folder, unpacked(inOf(w), "9.9.9", "edited"), drift("w => file:packages/w", inOf(w))})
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
	brings := func(version, text string) files { // a with a z in its archive
		return files{a + "/package.json": fmt.Sprintf(`{"name": "a", "version": %q, "bundleDependencies": ["z"]}`, version), a + "/index.js": text}
	}
	eachTool(t, func(tool string, lock func(...string) files) []row {
		base := lock("a 1.0.0 1", "z 1.0.0 2").with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z"), unpacked(z, "1.0.0", "z"))
		newer := lock("a 2.0.0 3", "z 1.0.0 2").with(brings("2.0.0", "a2"), unpacked(az, "1.1.0", "z11"))
		upgraded := "changed, 4 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: node_modules/a/index.js FILES(" + az + ") node_modules/a/package.json\n"
		first := "new, 4 added (new code): npm a 1.0.0, node_modules/a: node_modules/a/index.js FILES(" + az + ") node_modules/a/package.json\n"
		one := lock("z 1.0.0 2").with(unpacked(z, "1.0.0", "z"), files{z + "/README.md": "z"})
		dist := lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(a, "1.0.0", "a"), unpacked(deep, "1.0.0", "z"), unpacked(z, "1.0.0", "z"))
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
			{"an edit", base, files{az + "/index.js": "edited"}, "drift, 1 changed (files changed, same version): npm z 1.0.0, " + az + ": " + az + "/index.js\n"},
			{"an edit that says another version", base, unpacked(az, "1.1.0", "edited"), "drift, 2 changed (files changed, same version): npm z 1.0.0, " + az + ": FILES(" + az + ")\n"},

			{"further down, an upgrade", dist, lock("a 2.0.0 3", "z 1.0.0 2").with(unpacked(a, "2.0.0", "a2"), unpacked(deep, "1.0.0", "less")),
				"changed, 3 changed (new version, changed code): npm a 1.0.0 to 2.0.0, node_modules/a: " + deep + "/index.js FILES(node_modules/a)\n"},
			{"further down, an edit", dist, files{deep + "/index.js": "edited"}, "drift, 1 changed (files changed, same version): npm a 1.0.0, node_modules/a: " + deep + "/index.js\n"},
			{"further down, and the project gets the same one", dist.with(lock("a 1.0.0 1"), unpacked(z, "", "").removed()), lock("a 1.0.0 1", "z 1.0.0 2").with(unpacked(z, "1.0.0", "more")),
				"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
		}
		if tool == "bun.lock" { // it has a pin for each of these, which says so
			bundled := func(version string, hash byte) string {
				return fmt.Sprintf("    \"a/z\": [\"z@%s\", \"\", { \"bundled\": true }, \"sha512-%s\"],\n\n", version, digest(hash, 64))
			}
			base := lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.0.0", '5')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z"), unpacked(z, "1.1.0", "z11"))
			then := lock("a 2.0.0 3", "z 1.1.0 2", bundled("1.1.0", '2'))
			rows = append(rows,
				row{"an upgrade with the one that the project has", base, then.with(brings("2.0.0", "a2"), unpacked(az, "1.1.0", "z11")), upgraded},
				row{"the lockfile of that alone", base, then, "changed (bundled, no code changed): npm z 1.0.0 => bundled to 1.1.0 => bundled, LOCK\nroutine (no code changed): npm a 1.0.0 to 2.0.0, LOCK\n"},
				row{"a new one with the one that the project has", lock("z 1.1.0 2").with(unpacked(z, "1.1.0", "z11")), lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.1.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.1.0", "z11")), first},
				row{"the lockfile of a new one alone", lock("z 1.1.0 2").with(unpacked(z, "1.1.0", "z11")), lock("a 1.0.0 1", "z 1.1.0 2", bundled("1.1.0", '2')), "changed (bundled, no code changed): npm z 1.1.0 => bundled, LOCK\nroutine (no code changed): npm a 1.0.0, LOCK\n"},
				row{"the project gets the one that a has", lock("a 1.0.0 1", bundled("1.0.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z")), lock("a 1.0.0 1", "z 1.0.0 2", bundled("1.0.0", '2')).with(unpacked(z, "1.0.0", "z")),
					"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\n"},
				row{"a goes, and the project gets it", lock("a 1.0.0 1", bundled("1.0.0", '2')).with(brings("1.0.0", "a"), unpacked(az, "1.0.0", "z")), lock("z 1.0.0 2").with(brings("", "").removed(), unpacked(az, "", "").removed(), unpacked(z, "1.0.0", "z")),
					"new, 2 added (new code): npm z 1.0.0, node_modules/z: FILES(node_modules/z)\nroutine, 2 deleted (removed): npm a 1.0.0, node_modules/a\nroutine, 2 deleted (removed): npm z 1.0.0 => bundled, " + az + "\n"})
		}
		return rows
	})
}
