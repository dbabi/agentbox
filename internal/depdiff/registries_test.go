package depdiff

import (
	"fmt"
	"path"
	"strings"
	"testing"
)

// fromRegistry is the lockfile of a tool for the package own in the folder node_modules/NAME, which comes from this address.
func fromRegistry(tool, name, own, version, address string, hash byte) files {
	sum := "sha512-" + digest(hash, 64)
	switch tool {
	case "yarn.lock":
		request := version
		if name != own {
			request = "npm:" + own + "@" + version
		}
		return files{tool: fmt.Sprintf("# yarn lockfile v1\n\n\n%q:\n  version %q\n  resolved %q\n  integrity %s\n", name+"@"+request, version, address, sum)}
	case "pnpm-lock.yaml":
		what := version
		if name != own {
			what = own + "@" + version
		}
		return files{tool: fmt.Sprintf("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      '%s':\n        specifier: x\n        version: '%s'\n\npackages:\n\n  '%s@%s':\n    resolution: {integrity: %s, tarball: %s}\n",
			name, what, own, version, sum, address)}
	case "bun.lock":
		return files{tool: fmt.Sprintf("{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    %q: [%q, %q, {}, %q],\n  }\n}\n", name, own+"@"+version, address, sum)}
	}
	return files{tool: npm(fmt.Sprintf(`"node_modules/%s": {"name": %q, "version": %q, "resolved": %q, "integrity": %q}`, name, own, version, address, sum))}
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
					return fromRegistry(tool, name, own, version, registry+end, hash)
				}
				// as the report shows the pin, with the name that this tool's lockfile has for it
				pin := func(registry, own, version string) string {
					switch isAlias := own != name; {
					case tool == "package-lock.json" && registry == "https://registry.npmjs.org", !isAlias && registry == "https://registry.npmjs.org":
						return version
					case isAlias && (tool == "pnpm-lock.yaml" || registry == "https://registry.npmjs.org"):
						return version + " => npm:" + own
					case isAlias && tool != "package-lock.json":
						return version + " => " + registry + "/" + own
					}
					return version + " => " + registry
				}
				shown := func(own string) string {
					if tool == "package-lock.json" {
						return own
					}
					return name
				}
				before, now := pin(reg.registry, reg.own, "1.0.0"), pin(reg.registry, reg.own, "1.1.0")
				upgrade := "changed, 2 changed (new version, changed code): npm " + shown(reg.own) + " " + before + " to " + now + ", " + at + ": FILES(" + at + ")\n"
				moved := "anomaly, 2 changed (other source): npm " + shown(reg.own) + " " + before + " to " + pin(reg.elsewhere, reg.own, "1.1.0") + ", " + at + ": FILES(" + at + ")\n"
				alone := "routine (no code changed): npm " + shown(reg.own) + " " + before + " to " + now + ", LOCK\n"
				another := "anomaly, 2 changed (other source): npm " + shown(reg.other) + " " + before + " to " + pin(reg.registry, reg.other, "1.1.0") + ", " + at + ": FILES(" + at + ")\n"
				if tool == "pnpm-lock.yaml" && reg.own != name { // there the package has a pin under its own name too, with the address
					own := reg.own + " 1.0.0 => " + reg.registry
					moved = "anomaly (other source): npm " + own + " to 1.1.0 => " + reg.elsewhere + ", LOCK\n" + upgrade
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
