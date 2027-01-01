package depdiff

import (
	"fmt"
	"path"
	"strings"
	"testing"
)

// named is a package that the project has under this name, in node_modules/NAME, and where a lockfile says that it comes from.
type named struct {
	name, version, address string
	hash                   byte
}

// fromRegistry is the lockfile of a tool for the package own under each of these names. In pnpm-lock.yaml the package itself stands once.
func fromRegistry(tool, own string, pins ...named) files {
	var entries []string
	needs := "\nimporters:\n\n  .:\n    dependencies:\n"
	for i, p := range pins {
		sum, request, version := "sha512-"+digest(p.hash, 64), p.version, p.version
		if p.name != own {
			request, version = "npm:"+own+"@"+p.version, own+"@"+p.version
		}
		switch tool {
		case "yarn.lock":
			entries = append(entries, fmt.Sprintf("\n%q:\n  version %q\n  resolved %q\n  integrity %s\n", p.name+"@"+request, p.version, p.address, sum))
		case "pnpm-lock.yaml":
			if i == 0 {
				entries = append(entries, fmt.Sprintf("\n  '%s@%s':\n    resolution: {integrity: %s, tarball: %s}\n", own, p.version, sum, p.address))
			}
			needs += fmt.Sprintf("      '%s':\n        specifier: x\n        version: '%s'\n", p.name, version)
		case "bun.lock":
			entries = append(entries, fmt.Sprintf("    %q: [%q, %q, {}, %q],\n\n", p.name, own+"@"+p.version, p.address, sum))
		default:
			entries = append(entries, fmt.Sprintf(`"node_modules/%s": {"name": %q, "version": %q, "resolved": %q, "integrity": %q}`, p.name, own, p.version, p.address, sum))
		}
	}
	switch tool {
	case "yarn.lock":
		return files{tool: yarnLock(entries...)}
	case "pnpm-lock.yaml":
		return files{tool: pnpmLock(append(entries, needs)...)}
	case "bun.lock":
		return files{tool: bunLock(entries...)}
	}
	return files{tool: npm(entries...)}
}

// shownAs is how the report names the package own in the folder node_modules/NAME, and its version and source, by the lockfile of a tool: npm's has it by
// its own name, and the others' by the one in the project.
func shownAs(tool, name, own, version, registry string) (as, pin string) {
	source := registry
	if registry == "https://registry.npmjs.org" {
		source = ""
	}
	if name != own && tool != "package-lock.json" {
		if source != "" {
			source = " from " + source
		}
		return name, version + " => npm:" + own + source
	}
	if source != "" {
		version += " => " + source
	}
	return own, version
}

// TestRegistries: an upgrade of a package from another registry than npm's shows as one, if its address stays in the same place there. One from another
// place shows as that, and so does another package under the name of this one (#1126).
func TestRegistries(t *testing.T) {
	const name, at, digits = "@o/a", "node_modules/@o/a", "0123456789abcdef0123456789abcdef01234567"
	for _, reg := range []struct{ name, own, other, registry, elsewhere, end string }{ // in end NAME is the package's own name, and V its version
		{"npm", name, "@o/b", "https://registry.npmjs.org", "https://npm.example", "/NAME/-/FILE-V.tgz"},
		{"most others", name, "@o/b", "https://npm.example/x", "https://npm.example/y", "/NAME/-/FILE-V.tgz"},
		{"GitLab", name, "@o/b", "https://gitlab.com/api/v4/projects/7/packages/npm", "https://gitlab.com/api/v4/projects/8/packages/npm", "/NAME/-/NAME-V.tgz"},
		{"Google", name, "@o/b", "https://europe-npm.pkg.dev/p/r", "https://europe-npm.pkg.dev/p/s", "/NAME/-/NAME-V.tgz"},
		{"Forgejo", name, "@o/b", "https://codeberg.org/api/packages/o/npm", "https://codeberg.org/api/packages/p/npm", "/ESCAPED/-/V/FILE-V.tgz"},
		{"GitHub", name, "@o/b", "https://npm.pkg.github.com/download", "https://npm.example/download", "/NAME/V/" + digits},
		{"JSR", "@jsr/o__a", "@jsr/o__b", "https://npm.jsr.io", "https://npm.example", "/~/11/NAME/V.tgz"},
	} {
		for _, tool := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"} {
			t.Run(reg.name+", "+tool, func(t *testing.T) {
				lock := func(registry, own, version string, hash byte) files {
					end := strings.NewReplacer("NAME", own, "FILE", path.Base(own), "ESCAPED", strings.NewReplacer("@", "%40", "/", "%2F").Replace(own), "V", version).Replace(reg.end)
					return fromRegistry(tool, own, named{name, version, registry + end, hash})
				}
				as, before := shownAs(tool, name, reg.own, "1.0.0", reg.registry)
				_, now := shownAs(tool, name, reg.own, "1.1.0", reg.registry)
				_, from := shownAs(tool, name, reg.own, "1.1.0", reg.elsewhere)
				asOther, other := shownAs(tool, name, reg.other, "1.1.0", reg.registry)
				upgrade := "changed, 2 changed (new version, changed code): npm " + as + " " + before + " to " + now + ", " + at + ": FILES(" + at + ")\n"
				moved := "anomaly, 2 changed (other source): npm " + as + " " + before + " to " + from + ", " + at + ": FILES(" + at + ")\n"
				alone := "routine (no code changed): npm " + as + " " + before + " to " + now + ", LOCK\n"
				another := "anomaly, 2 changed (other source): npm " + asOther + " " + before + " to " + other + ", " + at + ": FILES(" + at + ")\n"
				if tool == "pnpm-lock.yaml" && reg.own != name { // there the package has a pin under its own name too
					own := reg.own + " 1.0.0 => " + reg.registry
					moved += "anomaly (other source): npm " + own + " to 1.1.0 => " + reg.elsewhere + ", LOCK\n"
					alone = "routine (no code changed): npm " + own + " to 1.1.0 => " + reg.registry + ", LOCK\n" + alone
					another += "routine (removed): npm " + own + ", LOCK\n"
				}

				base := lock(reg.registry, reg.own, "1.0.0", '1').with(unpacked(at, "1.0.0", "a"))
				files := unpacked(at, "1.1.0", "b")
				for _, r := range []row{
					{"an upgrade", base, lock(reg.registry, reg.own, "1.1.0", '2').with(files), upgrade},
					{"an upgrade from elsewhere", base, lock(reg.elsewhere, reg.own, "1.1.0", '2').with(files), moved},
					{"an upgrade in the lockfile alone", base, lock(reg.registry, reg.own, "1.1.0", '2'), alone},
					{"another package", base, lock(reg.registry, reg.other, "1.1.0", '2').with(files), another},
				} {
					r.want = inFull(r.want, tool)
					r.check(t, "")
				}
			})
		}
	}
}

// TestOtherNames: a package with another name in the project is the same one at a change of tool, and a copy of itself under a further name, wherever it
// comes from. Each tool has its own way to write that name (#1126).
func TestOtherNames(t *testing.T) {
	const name, own, at, further, folderB = "@o/a", "@jsr/o__a", "node_modules/@o/a", "b", "node_modules/b"
	has := func(at, version, text string) files { // its package.json has its own name
		return files{at + "/package.json": fmt.Sprintf(`{"name": %q, "version": %q}`, own, version), at + "/index.js": text}
	}
	tools := []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
	for _, reg := range []struct{ name, registry, elsewhere, end string }{
		{"npm", "https://registry.npmjs.org", "https://npm.example", "/@jsr/o__a/-/o__a-V.tgz"},
		{"JSR", "https://npm.jsr.io", "https://npm.example", "/~/11/@jsr/o__a/V.tgz"},
	} {
		pin := func(name, registry, version string, hash byte) named {
			return named{name, version, registry + strings.Replace(reg.end, "V", version, 1), hash}
		}
		first := pin(name, reg.registry, "1.0.0", '1')
		for _, from := range tools {
			base := fromRegistry(from, own, first).with(has(at, "1.0.0", "a"))
			for _, to := range tools {
				if from == to {
					continue
				}
				t.Run(reg.name+", "+from+" to "+to, func(t *testing.T) {
					then := func(registry, version, text string, hash byte) files {
						return fromRegistry(to, own, pin(name, registry, version, hash)).with(files{from: gone}, has(at, version, text))
					}
					as, before := shownAs(to, name, own, "1.0.0", reg.registry)
					_, now := shownAs(to, name, own, "1.1.0", reg.registry)
					_, other := shownAs(to, name, own, "1.1.0", reg.elsewhere)
					same := "routine (same pins): npm LOCK, LOCK\n"
					if to == "pnpm-lock.yaml" { // there the package has a pin under its own name too
						_, itself := shownAs(to, own, own, "1.0.0", reg.registry)
						same = "routine (no code changed): npm " + own + " " + itself + ", LOCK\n"
					}
					for _, r := range []row{
						{"nothing else", base, then(reg.registry, "1.0.0", "a", '1'), same},
						{"an edit", base, then(reg.registry, "1.0.0", "edited", '1'),
							"drift, 1 changed (files changed, same version): npm " + as + " " + before + ", " + at + ": " + at + "/index.js\n" + same},
						{"another hash", base, then(reg.registry, "1.0.0", "edited", '9'),
							"anomaly, 1 changed (same version, other hash): npm " + as + " " + before + ", " + at + ": " + at + "/index.js\n"},
						{"an upgrade", base, then(reg.registry, "1.1.0", "b", '2'),
							"changed, 2 changed (new version, changed code): npm " + as + " " + before + " to " + now + ", " + at + ": FILES(" + at + ")\n"},
						{"an upgrade from elsewhere", base, then(reg.elsewhere, "1.1.0", "b", '2'),
							"anomaly, 2 changed (other source): npm " + as + " " + before + " to " + other + ", " + at + ": FILES(" + at + ")\n"},
					} {
						r.want = inFull(r.want, to)
						r.check(t, "")
					}
				})
			}
			if from == "package-lock.json" {
				continue // in a project of npm's alone a package is no copy of another one
			}
			t.Run(reg.name+", a further name, "+from, func(t *testing.T) {
				_, same := shownAs(from, further, own, "1.0.0", reg.registry)
				_, other := shownAs(from, further, own, "1.0.0", reg.elsewhere)
				both := fromRegistry(from, own, first, pin(further, reg.registry, "1.0.0", '1'))
				end := ", " + folderB + ": FILES(" + folderB + ")\n"
				rows := []row{
					{"the same package", base, both.with(has(folderB, "1.0.0", "a")), "changed, 2 added (same files as another copy of it): npm " + further + " " + same + end},
					{"an edit", base, both.with(has(folderB, "1.0.0", "edited")), "drift, 2 added (files changed, same version): npm " + further + " " + same + end},
				}
				if from != "pnpm-lock.yaml" { // it has the package once, for both names
					rows = append(rows, row{"another package from elsewhere", base, fromRegistry(from, own, first, pin(further, reg.elsewhere, "1.0.0", '9')).with(has(folderB, "1.0.0", "b")),
						"new, 2 added (new code): npm " + further + " " + other + end})
				}
				for _, r := range rows {
					r.want = inFull(r.want, from)
					r.check(t, "")
				}
			})
		}
	}
}
