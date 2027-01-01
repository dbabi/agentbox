package depcheck

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// TestRegistries: where the address of a tarball has one of the forms that registries have, the source of the package is what stands before its name. So
// it is the same for the next version. With anything else in the address it is all of it (#1126).
func TestRegistries(t *testing.T) {
	const sha1, sha256 = "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, r := range []struct{ name, own, address, want string }{ // V is the version; with no want it is the address
		{"npm's own", "a", "https://registry.npmjs.org/a/-/a-V.tgz", "none"},
		{"npm's own, with a scope", "@s/a", "https://registry.npmjs.org/@s/a/-/a-V.tgz", "none"},
		{"most others", "a", "https://npm.example/a/-/a-V.tgz", "https://npm.example"},
		{"most others, with a scope", "@s/a", "https://npm.example/x/@s/a/-/a-V.tgz", "https://npm.example/x"},
		{"GitLab and Google", "@s/a", "https://gitlab.com/api/v4/projects/7/packages/npm/@s/a/-/@s/a-V.tgz", "https://gitlab.com/api/v4/projects/7/packages/npm"},
		{"Forgejo", "@s/a", "https://codeberg.org/api/packages/o/npm/%40s%2Fa/-/V/a-V.tgz", "https://codeberg.org/api/packages/o/npm"},
		{"Forgejo, with no scope", "a", "https://codeberg.org/api/packages/o/npm/a/-/V/a-V.tgz", "https://codeberg.org/api/packages/o/npm"},
		{"GitHub", "@s/a", "https://npm.pkg.github.com/download/@s/a/V/" + sha1, "https://npm.pkg.github.com/download"},
		{"GitHub, with a sha256", "@s/a", "https://npm.pkg.github.com/download/@s/a/V/" + sha256, "https://npm.pkg.github.com/download"},
		{"JSR", "@jsr/s__a", "https://npm.jsr.io/~/11/@jsr/s__a/V.tgz", "https://npm.jsr.io"},
		{"an older revision of JSR", "@jsr/s__a", "https://npm.jsr.io/~/7/@jsr/s__a/V.tgz", "https://npm.jsr.io"},
		{"the name twice", "a", "https://npm.example/a/-/a/-/a-V.tgz", "https://npm.example/a/-"},

		{"another form in npm's registry", "@s/a", "https://registry.npmjs.org/@s/a/-/@s/a-V.tgz", "https://registry.npmjs.org"},
		{"another name", "a", "https://npm.example/b/-/b-V.tgz", ""},
		{"another name before a version", "a", "https://codeberg.org/api/packages/o/npm/b/-/V/a-V.tgz", ""},
		{"another name before the digits", "@s/a", "https://npm.pkg.github.com/download/@s/b/V/" + sha1, ""},
		{"another name in JSR", "@jsr/s__a", "https://npm.jsr.io/~/11/@jsr/s__b/V.tgz", ""},
		{"another scope in the file", "@s/a", "https://gitlab.com/api/v4/projects/7/packages/npm/@s/a/-/@t/a-V.tgz", ""},
		{"no scope", "@s/a", "https://npm.example/a/-/a-V.tgz", ""},
		{"a name that ends in this one", "a", "https://npm.example/ba/-/a-V.tgz", ""},
		{"another version", "a", "https://npm.example/a/-/a-1.0.0.tgz", ""},
		{"another version before the file", "a", "https://codeberg.org/api/packages/o/npm/a/-/1.0.0/a-V.tgz", ""},
		{"another version before the digits", "@s/a", "https://npm.pkg.github.com/download/@s/a/1.0.0/" + sha1, ""},
		{"another version in JSR", "@jsr/s__a", "https://npm.jsr.io/~/11/@jsr/s__a/1.0.0.tgz", ""},
		{"a digit too few", "@s/a", "https://npm.pkg.github.com/download/@s/a/V/" + sha1[1:], ""},
		{"a digit too many", "@s/a", "https://npm.pkg.github.com/download/@s/a/V/" + sha1 + "0", ""},
		{"digits in capitals", "@s/a", "https://npm.pkg.github.com/download/@s/a/V/" + strings.ToUpper(sha1), ""},
		{"no digits", "@s/a", "https://npm.pkg.github.com/download/@s/a/V", ""},
		{"no revision", "@jsr/s__a", "https://npm.jsr.io/@jsr/s__a/V.tgz", ""},
		{"a revision that is no number", "@jsr/s__a", "https://npm.jsr.io/~/x/@jsr/s__a/V.tgz", ""},
		{"a revision that isn't before the name", "@jsr/s__a", "https://npm.jsr.io/~/11/x/@jsr/s__a/V.tgz", ""},
		{"a name with one escape", "@s/a", "https://codeberg.org/api/packages/o/npm/@s%2Fa/-/V/a-V.tgz", ""},
		{"a query behind it", "a", "https://npm.example/a/-/a-V.tgz?x", ""},
		{"a query before it", "@s/a", "https://e.example/evil.tgz?/@s/a/V/" + sha1, ""},
		{"a fragment before it", "@jsr/s__a", "https://e.example/evil.tgz#/~/11/@jsr/s__a/V.tgz", ""},
		{"no host", "@s/a", "https://@s/a/V/" + sha1, ""},
		{"a file", "@jsr/s__a", "file:x/~/11/@jsr/s__a/V.tgz", ""},
	} {
		t.Run(r.name, func(t *testing.T) {
			for _, version := range []string{"1.10.0", "2.0.0-rc.1"} {
				address := strings.ReplaceAll(r.address, "V", version)
				want := cmp.Or(r.want, address)
				if want == "none" {
					want = ""
				}
				if source, _, ok := locked(address, "", r.own, version, false); !ok || source != want {
					t.Errorf("%s of %s from %s: the source is %q, %v; want %q", version, r.own, address, source, ok, want)
				}
			}
		})
	}
}

// The answers of npm in these tables are those of npm 11.21.3: what its own code makes of the lockfile (arborist's
// loadVirtual, then the fetcher that pacote picks), and "npm ci" for what it checks.

// TestNPMLock: each package that npm installs from the packages of a lockfile is a pin with its source, its hash and
// its folder (#952).
func TestNPMLock(t *testing.T) {
	sample{"npm", NPMLock, `{
  "name": "r",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "r", "version": "1.0.0", "workspaces": ["lib"]},
    "lib": {"name": "l", "version": "5.0.0"},
    "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}", "dev": true},
    "node_modules/a/node_modules/@s/b": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/@s/b/-/b-2.0.0.tgz", "integrity": "{sha1}"},
    "node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true},
    "node_modules/al": {"name": "real", "version": "4.0.0", "resolved": "https://registry.npmjs.org/real/-/real-4.0.0.tgz", "integrity": "{sha256}"},
    "node_modules/l": {"resolved": "lib", "link": true}
  }
}
`, `a|1.0.0|{sha512}|node_modules/a/
@s/b|2.0.0|{sha1}|node_modules/a/node_modules/@s/b/
c|3.0.0 => bundled||node_modules/a/node_modules/c/
real|4.0.0|{sha256}|node_modules/al/
l|=> file:lib||node_modules/l/
`}.check(t, []change{
		// where a package comes from
		{"no resolved", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", `, "", "", ""},
		{"an empty resolved", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "", "", ""},
		{"a resolved of false", `"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "false", "", ""},
		{"a resolved of null", `"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "null", "", ""},
		{"another registry", "https://registry.npmjs.org/a/-/", "https://npm.example/a/-/", "a|1.0.0|", "a|1.0.0 => https://npm.example|"},
		{"another registry with a path", "https://registry.npmjs.org/a/-/", "https://npm.example/~npm/a/-/", "a|1.0.0|", "a|1.0.0 => https://npm.example/~npm|"},
		{"npm's registry without TLS", "https://registry.npmjs.org/a/-/", "http://registry.npmjs.org/a/-/", "a|1.0.0|", "a|1.0.0 => http://registry.npmjs.org|"},
		{"npm's registry under another port", "https://registry.npmjs.org/a/-/", "https://registry.npmjs.org:444/a/-/", "a|1.0.0|", "a|1.0.0 => https://registry.npmjs.org:444|"},
		{"another name's tarball", "/a/-/a-1.0.0.tgz", "/x/-/x-1.0.0.tgz", "a|1.0.0|", "a|1.0.0 => https://registry.npmjs.org/x/-/x-1.0.0.tgz|"},
		{"another version's tarball", "/a/-/a-1.0.0.tgz", "/a/-/a-1.0.1.tgz", "a|1.0.0|", "a|1.0.0 => https://registry.npmjs.org/a/-/a-1.0.1.tgz|"},
		{"a tarball with a query", "/a/-/a-1.0.0.tgz", "/a/-/a-1.0.0.tgz?x", "a|1.0.0|", "a|1.0.0 => https://registry.npmjs.org/a/-/a-1.0.0.tgz?x|"},
		{"a tarball outside a registry", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://e.example/a-1.0.0.tgz", "a|1.0.0|", "a|1.0.0 => https://e.example/a-1.0.0.tgz|"},
		{"npm's form behind a fragment", "https://registry.npmjs.org/a/-/", "https://e.example/evil.tgz#/a/-/", "a|1.0.0|", "a|1.0.0 => https://e.example/evil.tgz#/a/-/a-1.0.0.tgz|"},
		{"npm's form behind a query", "https://registry.npmjs.org/a/-/", "https://e.example/evil.tgz?/a/-/", "a|1.0.0|", "a|1.0.0 => https://e.example/evil.tgz?/a/-/a-1.0.0.tgz|"},
		{"npm's form without a host", "https://registry.npmjs.org/a/-/", "https://a/-/", "a|1.0.0|", "a|1.0.0 => https://a/-/a-1.0.0.tgz|"},
		{"npm's form in a file", "https://registry.npmjs.org/a/-/", "file:x/a/-/", "a|1.0.0|", "a|1.0.0 => file:x/a/-/a-1.0.0.tgz|"},
		{"npm's form in 1,024 bytes", "https://registry.npmjs.org/a/-/", "https://e.example/" + long(990) + "/a/-/", "a|1.0.0|", "a|1.0.0 => https://e.example/" + long(990) + "|"},
		{"the scope's own name", "/@s/b/-/b-2", "/b/-/b-2", "b|2.0.0|", "b|2.0.0 => https://registry.npmjs.org/b/-/b-2.0.0.tgz|"},
		{"the alias, not the package", "/real/-/real-4", "/al/-/al-4", "real|4.0.0|", "real|4.0.0 => https://registry.npmjs.org/al/-/al-4.0.0.tgz|"},
		{"no version", `"name": "real", "version": "4.0.0"`, `"name": "real"`, "real|4.0.0|", "real|=> https://registry.npmjs.org/real/-/real-4.0.0.tgz|"},
		{"no version, and its form", `"name": "real", "version": "4.0.0", "resolved": "https://registry.npmjs.org/real/-/real-4.0.0.tgz"`,
			`"name": "real", "resolved": "https://registry.npmjs.org/real/-/real-.tgz"`, "real|4.0.0|", "real|=> https://registry.npmjs.org/real/-/real-.tgz|"},
		{"a git repository", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "git+ssh://git@github.com/x/a.git#0123", "a|1.0.0|{sha512}", "a|1.0.0 => git+ssh://git@github.com/x/a.git#0123|"},
		{"npm's form on a git host", "https://registry.npmjs.org/a/-/", "https://bitbucket.org/a/-/", "a|1.0.0|{sha512}", "a|1.0.0 => https://bitbucket.org/a/-/a-1.0.0.tgz|"},
		// npm checks this hash if the project bundles a, and not if a bundles c. Then it checks only the hash of a
		{"a bundled package with a resolved", `"3.0.0",`, `"3.0.0", "resolved": "https://registry.npmjs.org/c/-/c-3.0.0.tgz", "integrity": "{sha384}",`, "c|3.0.0 => bundled|", "c|3.0.0|{sha384}"},
		{"a bundled package with a hash", `"3.0.0",`, `"3.0.0", "integrity": "{sha512}",`, "", ""},
		{"a package that the project bundles, and one below it", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"inBundle": true`, "c|3.0.0 => bundled|", "c|3.0.0|"},
		{"a package below a bundled one", `"inBundle": true},`, `"inBundle": true}, "node_modules/a/node_modules/c/node_modules/d": {"version": "1.0.0", "inBundle": true},`,
			"real|", "d|1.0.0 => bundled||node_modules/a/node_modules/c/node_modules/d/\nreal|"},
		{"a bundled package in one without an entry", `"inBundle": true},`, `"inBundle": true}, "node_modules/x/node_modules/y": {"version": "1.0.0", "inBundle": true},`,
			"node_modules/l/\n", "node_modules/l/\ny|1.0.0 => bundled||node_modules/x/node_modules/y/\n"},
		{"a word for a version", `"version": "1.0.0", "resolved"`, `"version": "1.0rc1", "resolved"`, "a|1.0.0|", "a|1.0rc1 => https://registry.npmjs.org/a/-/a-1.0.0.tgz|"},
		{"a version that ends nearly like a tarball", `"version": "1.0.0", "resolved"`, `"version": "1.0.0-x.tgz1", "resolved"`, "a|1.0.0|", "a|1.0.0-x.tgz1 => https://registry.npmjs.org/a/-/a-1.0.0.tgz|"},

		// what npm checks. Below a package with hasShrinkwrap it goes by the npm-shrinkwrap.json in that one's tarball
		{"a package with a shrinkwrap of its own", `"dev": true`, `"hasShrinkwrap": true`, "|{sha1}|", "||"},
		{"a package below two others, the outer one with a shrinkwrap", `"dev": true}`, `"hasShrinkwrap": true}, "node_modules/a/node_modules/c/node_modules/d": {"version": "1.0.0", "integrity": "{sha512}"}`,
			"|{sha1}|node_modules/a/node_modules/@s/b/\nc|3.0.0 => bundled||node_modules/a/node_modules/c/\n",
			"||node_modules/a/node_modules/@s/b/\nc|3.0.0 => bundled||node_modules/a/node_modules/c/\nd|1.0.0||node_modules/a/node_modules/c/node_modules/d/\n"},
		{"a hasShrinkwrap of false", `"dev": true`, `"hasShrinkwrap": false`, "", ""},
		// Of a package with no resolved it takes the registry's own sha512 over a weaker hash
		{"a hash of a git host's page", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://github.com/x/a", "a|1.0.0|{sha512}", "a|1.0.0 => https://github.com/x/a|"},
		{"sha1 with no resolved", `"resolved": "https://registry.npmjs.org/@s/b/-/b-2.0.0.tgz", `, "", "|{sha1}|", "||"},
		{"sha256 with no resolved", `"resolved": "https://registry.npmjs.org/real/-/real-4.0.0.tgz", `, "", "|{sha256}|", "||"},
		{"sha256 and sha512 with no resolved", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "`, `"integrity": "{sha256} `, "", ""},
		{"every hash", `"integrity": "{sha512}"`, `"integrity": "{sha1} {sha384}\t{sha256}  {sha224}\n{sha512} {sha384} {sha512}"`, "", ""},
		{"sha1 and sha224", "{sha512}", "{sha1} {sha224} {sha1}", "{sha512}", "{sha224}"},
		{"a byte order mark between two hashes", "{sha512}", "{sha512}\ufeff{sha1}", "", ""},
		{"a sign between two hashes that is no space in JavaScript", "{sha512}", "{sha512}\u0085{sha1}", "|{sha512}|", "||"},
		{"two hashes of one kind", "{sha512}", "sha512-" + digest(2, 64) + " {sha512}", "{sha512}", "{sha512} sha512-" + digest(2, 64)},
		{"options", "{sha512}", "{sha512}?x?y", "", ""},
		{"no hash", `, "integrity": "{sha512}"`, "", "|{sha512}|", "||"},
		{"an empty hash", "{sha512}", "", "|{sha512}|", "||"},
		{"MD5", "{sha512}", "md5-" + digest(1, 16), "|{sha512}|", "||"},
		{"another case", "{sha512}", "SHA512-" + digest(1, 64), "|{sha512}|", "||"},
		{"a digest that is too short", "{sha512}", "sha512-" + digest(1, 63), "|{sha512}|", "||"},
		{"a digest that is too long", "{sha512}", "sha512-" + digest(1, 65), "|{sha512}|", "||"},
		{"a digest of another kind", "{sha512}", "sha512-" + digest(1, 20), "|{sha512}|", "||"},
		{"no base64", "{sha512}", "sha512-" + strings.Replace(digest(1, 64), "E", "_", 1), "|{sha512}|", "||"},
		{"a hash without its kind", "{sha512}", digest(1, 64), "|{sha512}|", "||"},
		{"a stronger hash that can't match", "{sha512}", "{sha1} sha512-AA==", "|{sha512}|", "||"},
		{"a weaker hash that can't match", "{sha512}", "sha1-AA== {sha512}", "", ""},
		{"one of the same kind that can't match", "{sha512}", "{sha512} sha512-AA==", "", ""},
		{"stronger kinds without a digest", "{sha512}", "{sha1} sha256 sha384- sha512-?x", "{sha512}", "{sha1}"},

		// which entries are pins
		{"a package outside the project", `"lib": {`, `"../x/node_modules/y": {"version": "1.0.0"}, "lib": {`, "a|1.0.0|{sha512}|node_modules/a/\n", "y|1.0.0\na|1.0.0|{sha512}|node_modules/a/\n"},
		{"such a package with a folder of 1,024 bytes", `"lib": {`, `"../` + long(1005) + `/node_modules/y": {"version": "1.0.0"}, "lib": {`, "a|1.0.0|{sha512}|node_modules/a/\n", "y|1.0.0\na|1.0.0|{sha512}|node_modules/a/\n"},
		{"packages of two workspaces that differ in case", `"lib": {`, `"LIB/node_modules/x": {"version": "1.0.0"}, "Lib/node_modules/x": {"version": "2.0.0"}, "lib": {`,
			"a|1.0.0|{sha512}|node_modules/a/\n", "x|1.0.0||LIB/node_modules/x/\nx|2.0.0||Lib/node_modules/x/\na|1.0.0|{sha512}|node_modules/a/\n"},
		{"a folder that came with its package", `"node_modules/al": {`, `"node_modules/a/packages/p": {}, "node_modules/@s/q/p": {"version": "x y"}, "node_modules/al": {`, "", ""},
		{"such a folder of 1,024 bytes", `"node_modules/al": {`, `"node_modules/a/` + long(1009) + `": {}, "node_modules/al": {`, "", ""},
		{"a package in such a folder", `"node_modules/al": {`, `"node_modules/a/packages/p/node_modules/q": {"version": "1.0.0"}, "node_modules/al": {`,
			"real|", "q|1.0.0||node_modules/a/packages/p/node_modules/q/\nreal|"},
		{"every sign of a name", "node_modules/al", "node_modules/al-_.~!*'()0", "node_modules/al", "node_modules/al-_.~!*'()0"},
		{"every sign of a scope", "node_modules/al", "node_modules/a/node_modules/@s_.~!*'()-/al", "c|3.0.0 => bundled||node_modules/a/node_modules/c/\nreal|4.0.0|{sha256}|node_modules/al/",
			"real|4.0.0|{sha256}|node_modules/a/node_modules/@s_.~!*'()-/al/\nc|3.0.0 => bundled||node_modules/a/node_modules/c/"},
		{"a name of 1,010 bytes, 1,024 with its folder", "node_modules/al", "node_modules/a" + long(1009), "node_modules/al", "node_modules/a" + long(1009)},
		{"a folder with another name", `"lib": {`, `"x y": {"version": "x y"}, ".x": {}, "lib": {`, "", ""},
		{"no packages", `"packages"`, `"Packages"`, `a|1.0.0|{sha512}|node_modules/a/
@s/b|2.0.0|{sha1}|node_modules/a/node_modules/@s/b/
c|3.0.0 => bundled||node_modules/a/node_modules/c/
real|4.0.0|{sha256}|node_modules/al/
l|=> file:lib||node_modules/l/
`, ""},

		{"a key with two slashes", "node_modules/al", "node_modules//al", "", "syntax"},
		{"a key with a period", "node_modules/al", "./node_modules/al", "", "syntax"},
		{"a key that goes up", "node_modules/al", "x/../node_modules/al", "", "syntax"},
		{"a key that ends in a slash", "node_modules/al", "node_modules/al/", "", "syntax"},
		{"an absolute key", "node_modules/al", "/node_modules/al", "", "syntax"},
		{"a key of a period", `"lib": {`, `".": {}, "lib": {`, "", "syntax"},
		{"a scope with no name", "node_modules/al", "node_modules/@s", "", "syntax"},
		{"a name that starts with a period", "node_modules/al", "node_modules/.al", "", "syntax"},
		{"a name with a space", "node_modules/al", "node_modules/a l", "", "syntax"},
		{"a name with a backslash", "node_modules/al", `node_modules/a\\l`, "", "syntax"},
		{"a name with a control character", "node_modules/al", `node_modules/a\u0000l`, "", "syntax"},
		{"a backslash before node_modules", `"lib": {`, `"lib\\node_modules/x": {"version": "1.0.0"}, "lib": {`, "", "syntax"},
		{"a folder with a backslash", `"lib": {`, `"x\\y": {}, "lib": {`, "", "syntax"},
		{"a name of 1,011 bytes, 1,025 with its folder", "node_modules/al", "node_modules/a" + long(1010), "", "syntax"},
		{"an alias that is no name", `"name": "real"`, `"name": "re al"`, "", "syntax"},
		{"an alias with two slashes", `"name": "real"`, `"name": "@s/re/al"`, "", "syntax"},
		{"two folders that differ in case", `"node_modules/al": {`, `"node_modules/A": {"version": "1.0.0"}, "node_modules/al": {`, "", "syntax"},
		{"two folders in one package that differ in case", `"node_modules/al": {`, `"node_modules/a/node_modules/C": {"version": "1.0.0"}, "node_modules/al": {`, "", "syntax"},
		{"an entry of null", `"lib": {"name": "l", "version": "5.0.0"}`, `"lib": null`, "", "syntax"},
		{"a package outside the project with a folder of 1,025 bytes", `"lib": {`, `"../` + long(1006) + `/node_modules/y": {"version": "1.0.0"}, "lib": {`, "", "syntax"},
		{"a folder of 1,025 bytes in a package", `"node_modules/al": {`, `"node_modules/a/` + long(1010) + `": {}, "node_modules/al": {`, "", "syntax"},
		{"a tarball for a version", `"version": "1.0.0", "resolved"`, `"version": "1.0.0-x.tgz", "resolved"`, "", "syntax"},
		{"a tarball of another kind", `"version": "1.0.0", "resolved"`, `"version": "1.0.0-x.tar.gz", "resolved"`, "", "syntax"},
		{"a tarball in upper case", `"version": "1.0.0", "resolved"`, `"version": "1.0.0-x.TAR", "resolved"`, "", "syntax"},
		{"a version with the sign of a range", `"version": "1.0.0", "resolved"`, `"version": "^1.0.0", "resolved"`, "", "syntax"},
		{"a source for a version", `"version": "1.0.0", "resolved"`, `"version": "npm:x@1.0.0", "resolved"`, "", "syntax"},
		{"a version with a space", `"version": "1.0.0", "resolved"`, `"version": "1.0.0 => bundled", "resolved"`, "", "syntax"},
		{"a version of 1,025 bytes", `"version": "1.0.0", "resolved"`, `"version": "` + long(1025) + `", "resolved"`, "", "syntax"},
		{"npm's form in 1,025 bytes", "https://registry.npmjs.org/a/-/", "https://e.example/" + long(991) + "/a/-/", "", "syntax"},
		{"a source of 1,025 bytes", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://e.example/" + long(1007), "", "syntax"},

		// JSON, and the version of the lockfile
		{"version 2", `"lockfileVersion": 3`, `"lockfileVersion": 2`, "", ""},
		{"a folder for the version of a project that has an entry", `"lockfileVersion": 3,`, `"lockfileVersion": 3, "version": "file:node_modules/a",`, "", ""},
		{"a name twice", `"name": "real"`, `"name": "real", "name": "real"`, "", "syntax at line 11"},
		{"a name twice in what isn't read", `"dev": true`, `"x": {"y": 1, "y": 1}`, "", "syntax at line 8"},
		{"an entry twice", `"node_modules/al"`, `"node_modules/a"`, "", "syntax at line 11"},
		{"a byte order mark", "{\n  \"name\": \"r\"", "\ufeff{\n  \"name\": \"r\"", "", "syntax at line 1"},
		{"bad UTF-8", `"name": "real"`, "\"name\": \"re\xffal\"", "", "syntax at line 11"},
		{"half a character", `"name": "real"`, `"name": "re\ud800al"`, "", "syntax at line 11"},
		{"a comment", `"requires": true,`, `"requires": true, // x`, "", "syntax at line 4"},
		{"a comma too many", `"link": true}`, `"link": true,}`, "", "syntax at line 12"},
		{"a second value", "  }\n}\n", "  }\n}\n{}", "", "syntax at line 15"},
		{"the end is cut off", "  }\n}\n", "", "", "syntax at line 13"},
		{"a number for a resolved", `"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "1", "", "syntax at line 8"},
		{"a truth for a resolved", `"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "true", "", "syntax at line 8"},
		{"a number for a version", `"version": "1.0.0", "resolved"`, `"version": 1, "resolved"`, "", "syntax at line 8"},
		{"a source that npm reads and never writes", `"dev": true`, `"_resolved": "git+ssh://git@github.com/x/a.git"`, "", "syntax at line 8"},
		{"a hash that npm reads and never writes", `"dev": true`, `"_integrity": "{sha512}"`, "", "syntax at line 8"},
		{"a shrinkwrap that npm reads and never writes", `"dev": true`, `"_hasShrinkwrap": null`, "", "syntax at line 8"},
		{"scripts, which npm runs and never writes", `"dev": true`, `"scripts": {"postinstall": "id"}`, "", "syntax at line 8"},
		{"a list for an integrity", `"integrity": "{sha512}"`, `"integrity": ["{sha512}"]`, "", "syntax at line 8"},
		{"a list for an entry", `"": {"name": "r", "version": "1.0.0", "workspaces": ["lib"]}`, `"": []`, "", "syntax at line 6"},
		{"a list of packages", `"packages": {`, `"packages": [], "x": {`, "", "syntax at line 5"},
		{"version 0", `"lockfileVersion": 3`, `"lockfileVersion": 0`, "", "version"},
		{"version 4", `"lockfileVersion": 3`, `"lockfileVersion": 4`, "", "version"},
		{"version 3.0", `"lockfileVersion": 3`, `"lockfileVersion": 3.0`, "", "version"},
		{"a text for the version", `"lockfileVersion": 3`, `"lockfileVersion": "3"`, "", "version"},
		{"the version null", `"lockfileVersion": 3`, `"lockfileVersion": null`, "", "version"},
		{"no version of the lockfile", `"lockfileVersion": 3,`, "", "", "version"},
		{"the version in another case", `"lockfileVersion": 3`, `"LockfileVersion": 3`, "", "version"},
	})
}

// TestNPMLinks: a link is a pin with the name of its folder and its target as the source. npm fails on one whose target
// has no entry, or is a link (#952).
func TestNPMLinks(t *testing.T) {
	sample{"npm", NPMLock, `{"lockfileVersion": 3, "packages": {
  "": {},
  "lib": {"name": "real"}, "node_modules/l": {"resolved": "lib", "link": true}
}}
`, "l|=> file:lib||node_modules/l/\n"}.check(t, []change{
		{"a folder outside the project", `"lib": {"name": "real"}, "node_modules/l": {"resolved": "lib"`, `"../lib/x y": {}, "node_modules/l": {"resolved": "../lib/x y"`, "file:lib", "file:../lib/x y"},
		{"the project", `"resolved": "lib"`, `"resolved": ""`, "=> file:lib", "=> file:"},
		{"the project, as a period", `"resolved": "lib"`, `"resolved": "."`, "=> file:lib", "=> file:"},
		{"a target that isn't in its shortest form", `"resolved": "lib"`, `"resolved": "./x/../lib/"`, "", ""},
		{"a name, a version and a hash of its own", `"link": true`, `"link": true, "name": ".x y", "version": "^1 2", "integrity": "{sha384}"`, "", ""},
		{"a package beside the link", `"link": true}`, `"link": true}, "node_modules/l0": {"version": "1.0.0"}`, "node_modules/l/\n", "node_modules/l/\nl0|1.0.0||node_modules/l0/\n"},
		{"a package below the target", `"link": true}`, `"link": true}, "lib/node_modules/x": {"version": "1.0.0"}`, "l|", "x|1.0.0||lib/node_modules/x/\nl|"},
		{"a target of 1,016 bytes, 1,024 in the pin", `"lib": {"name": "real"}, "node_modules/l": {"resolved": "lib"`, `"` + long(1016) + `": {}, "node_modules/l": {"resolved": "` + long(1016) + `"`,
			"file:lib", "file:" + long(1016)},
		{"a way of 1,024 bytes to the target", `"resolved": "lib"`, `"resolved": "` + strings.Repeat("./", 510) + `/lib"`, "", ""},
		{"another package", `"resolved": "lib", "link": true}`, `"resolved": "node_modules/x", "link": true}, "node_modules/x": {"version": "1.0.0"}`, "file:lib||node_modules/l/\n", "file:node_modules/x||node_modules/l/\nx|1.0.0||node_modules/x/\n"},

		{"a target with no entry", `"resolved": "lib"`, `"resolved": "lib/x"`, "", "syntax"},
		{"itself", `"resolved": "lib"`, `"resolved": "node_modules/l"`, "", "syntax"},
		{"another link", `"resolved": "lib", "link": true}`, `"resolved": "node_modules/k", "link": true}, "node_modules/k": {"resolved": "lib", "link": true}`, "", "syntax"},
		{"an absolute target", `"resolved": "lib"`, `"resolved": "/lib"`, "", "syntax"},
		{"a target with a line end of Unicode", `"lib": {"name": "real"}, "node_modules/l": {"resolved": "lib"`, `"l\u2028b": {}, "node_modules/l": {"resolved": "l\u2028b"`, "", "syntax"},
		{"no target", `"resolved": "lib", `, "", "", "syntax"},
		{"a target of false", `"resolved": "lib"`, `"resolved": false`, "", "syntax"},
		{"a target of null", `"resolved": "lib"`, `"resolved": null`, "", "syntax"},
		{"a link outside node_modules", `"node_modules/l"`, `"l"`, "", "syntax"},
		{"a package below the link", `"link": true}`, `"link": true}, "node_modules/l/node_modules/x": {"version": "1.0.0"}`, "", "syntax"},
		{"a way of 1,025 bytes to the target", `"resolved": "lib"`, `"resolved": "` + strings.Repeat("./", 511) + `lib"`, "", "syntax"},
		{"a target of 1,017 bytes, 1,025 in the pin", `"lib": {"name": "real"}, "node_modules/l": {"resolved": "lib"`, `"` + long(1017) + `": {}, "node_modules/l": {"resolved": "` + long(1017) + `"`, "", "syntax"},
	})
}

// TestNPMSigns: the signs that a name, a scope and a version can hold, among the first 256 of Unicode (#952).
func TestNPMSigns(t *testing.T) {
	const word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for _, c := range []struct{ where, name, version, signs string }{
		{"the start of a name", "%sx", "1.0.0", word + "-_~!*'()"},
		{"a name", "x%s", "1.0.0", word + "-_~!*'()."},
		{"the start of a scope", "@%sx/x", "1.0.0", word + "-_~!*'()"},
		{"a scope", "@x%s/x", "1.0.0", word + "-_~!*'()."},
		{"the start of a version", "x", "%sx", word},
		{"a version", "x", "x%s", word + "-_.+"},
	} {
		for sign := range rune(256) {
			name, version := strings.Replace(c.name, "%s", string(sign), 1), strings.Replace(c.version, "%s", string(sign), 1)
			text, err := json.Marshal(map[string]any{"lockfileVersion": 1, "dependencies": map[string]any{name: map[string]string{"version": version}}})
			if err != nil {
				t.Fatal(err)
			}
			want := "syntax"
			if strings.ContainsRune(c.signs, sign) {
				want = fmt.Sprintf("%s|%s||node_modules/%s/\n", name, version, name)
			}
			ps, err := NPMLock(text)
			if got := show("npm", ps, err); got != want {
				t.Errorf("%q in %s gives %q, want %q", sign, c.where, got, want)
			}
		}
	}
}

// TestNPMLock1: version 1 has each package in dependencies, one nested in the other (#952).
func TestNPMLock1(t *testing.T) {
	sample{"npm", NPMLock, `{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {
      "version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}", "requires": {"c": "^3.0.0"},
      "dependencies": {
        "@s/b": {"version": "2.0.0", "resolved": "https://npm.example/@s/b/-/b-2.0.0.tgz", "integrity": "{sha1}"},
        "c": {"version": "3.0.0", "bundled": true}
      }
    },
    "al": {"version": "npm:@s/real@4.0.0", "resolved": "https://registry.npmjs.org/@s/real/-/real-4.0.0.tgz", "integrity": "{sha256}"},
    "g": {"version": "git+ssh://git@github.com/x/g.git#0123", "from": "g@github:x/g"},
    "l": {"version": "file:lib", "dependencies": {"d": {"version": "5.0.0"}}},
    "t": {"version": "https://e.example/t.tgz", "integrity": "{sha384}"}
  }
}
`, `a|1.0.0|{sha512}|node_modules/a/
@s/b|2.0.0 => https://npm.example|{sha1}|node_modules/a/node_modules/@s/b/
c|3.0.0 => bundled||node_modules/a/node_modules/c/
@s/real|4.0.0|{sha256}|node_modules/al/
g|=> git+ssh://git@github.com/x/g.git#0123 g@github:x/g||node_modules/g/
l|=> file:lib||node_modules/l/
d|5.0.0||lib/node_modules/d/
t|=> https://e.example/t.tgz|{sha384}|node_modules/t/
`}.check(t, []change{
		{"a version of the project", `"lockfileVersion": 1,`, `"lockfileVersion": 1, "version": "1.0.0",`, "", ""},
		{"a folder for the version of the project", `"lockfileVersion": 1,`, `"lockfileVersion": 1, "version": "file:lib",`, "", "syntax"},
		{"no resolved", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", `, "", "", ""},
		{"neither resolved nor integrity", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}", `, "", "|{sha512}|", "||"},
		{"a from instead of them", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}"`, `"from": "github:x/a"`, "a|1.0.0|{sha512}|", "a|1.0.0 => github:x/a||"},
		{"a from beside them", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"from": "github:x/a", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "", ""},
		{"a from beside a hash", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"from": "github:x/a"`, "", ""},
		{"a from beside a resolved without a hash", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}"`,
			`"from": "github:x/a", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "|{sha512}|", "||"},
		{"a from of a folder beside them", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"from": "file:../a", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "", ""},
		{"a from of a bundled package", `"3.0.0", "bundled": true`, `"3.0.0", "bundled": true, "from": "github:x/c"`, "=> bundled", "=> github:x/c"},
		{"a from beside the hash of a bundled package", `"3.0.0", "bundled": true`, `"3.0.0", "bundled": true, "from": "github:x/c", "integrity": "{sha512}"`, "", ""},
		{"a package that the project bundles, and one below it", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"bundled": true`, "c|3.0.0 => bundled|", "c|3.0.0|"},
		{"a package below a bundled one", `"bundled": true}`, `"bundled": true, "dependencies": {"e": {"version": "1.0.0", "bundled": true}}}`,
			"@s/real|", "e|1.0.0 => bundled||node_modules/a/node_modules/c/node_modules/e/\n@s/real|"},
		{"a bundled package in a link", `{"version": "5.0.0"}`, `{"version": "5.0.0", "bundled": true}`, "d|5.0.0|", "d|5.0.0 => bundled|"},
		{"a bundled package in a link that the project bundles", `"file:lib", "dependencies": {"d": {"version": "5.0.0"`, `"file:lib", "bundled": true, "dependencies": {"d": {"version": "5.0.0", "bundled": true`, "", ""},
		{"no version", `"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", `, "", "a|1.0.0|", "a||"},
		{"another tarball", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://e.example/a.tgz", "a|1.0.0|", "a|1.0.0 => https://e.example/a.tgz|"},
		{"a file for a resolved", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "file:a.tgz", "a|1.0.0|", "a|1.0.0 => file:a.tgz|"},
		{"an alias for a name without a scope", `npm:@s/real@4.0.0", "resolved": "https://registry.npmjs.org/@s/real/`, `npm:real@4.0.0", "resolved": "https://registry.npmjs.org/real/`, "@s/real|", "real|"},
		{"an alias for a name of one letter", `npm:@s/real@4.0.0", "resolved": "https://registry.npmjs.org/@s/real/-/real-`, `npm:r@4.0.0", "resolved": "https://registry.npmjs.org/r/-/r-`, "@s/real|", "r|"},
		{"a version of one sign", `"5.0.0"`, `"5"`, "d|5.0.0|", "d|5|"},
		{"a version of 1,024 bytes", `"5.0.0"`, `"` + long(1024) + `"`, "d|5.0.0|", "d|" + long(1024) + "|"},
		{"git without a from", `, "from": "g@github:x/g"`, "", " g@github:x/g|", "|"},
		{"a tarball without a hash", `t.tgz", "integrity": "{sha384}"`, `t.tgz"`, "|{sha384}|", "||"},
		{"a tarball in a file", "https://e.example/t.tgz", "file:t/t.TGZ", "https://e.example/t.tgz", "file:t/t.TGZ"},
		{"a link to a folder outside", "file:lib", "file:../lib", "l|=> file:lib||node_modules/l/\nd|5.0.0||lib/node_modules/d/", "l|=> file:../lib||node_modules/l/\nd|5.0.0"},
		{"a folder of 1,024 bytes outside", `"file:lib", "dependencies": {"d"`, `"file:../lib", "dependencies": {"` + long(1003) + `"`,
			"l|=> file:lib||node_modules/l/\nd|5.0.0||lib/node_modules/d/", "l|=> file:../lib||node_modules/l/\n" + long(1003) + "|5.0.0"},
		{"a link to the project", "file:lib", "file:", "l|=> file:lib||node_modules/l/\nd|5.0.0||lib/", "l|=> file:||node_modules/l/\nd|5.0.0||"},
		{"a link to the project, with a package that it bundles", `"file:lib", "dependencies": {"d": {"version": "5.0.0"`, `"file:.", "dependencies": {"d": {"version": "5.0.0", "bundled": true`,
			"l|=> file:lib||node_modules/l/\nd|5.0.0||lib/", "l|=> file:.||node_modules/l/\nd|5.0.0||"},
		{"a link to the project, with a package below one that it bundles", `"file:lib", "dependencies": {"d": {"version": "5.0.0"`,
			`"file:.", "dependencies": {"d": {"version": "5.0.0", "bundled": true, "dependencies": {"e": {"version": "1.0.0", "bundled": true}}`,
			"l|=> file:lib||node_modules/l/\nd|5.0.0||lib/node_modules/d/\n", "l|=> file:.||node_modules/l/\nd|5.0.0||node_modules/d/\ne|1.0.0||node_modules/d/node_modules/e/\n"},
		{"a link to the project, with its own packages again", `"file:lib", "dependencies": {"d": {"version": "5.0.0"}}`, `"file:", "dependencies": {"t": {"version": "https://e.example/t.tgz", "integrity": "{sha384}"}}`,
			"l|=> file:lib||node_modules/l/\nd|5.0.0||lib/node_modules/d/\nt|=> https://e.example/t.tgz|{sha384}|node_modules/t/\n", "l|=> file:||node_modules/l/\nt|=> https://e.example/t.tgz|{sha384}|node_modules/t/\n"},
		{"two links to one folder", `"t": {`, `"m": {"version": "file:./lib", "dependencies": {"d": {"version": "5.0.0"}}}, "t": {`, "t|", "m|=> file:./lib||node_modules/m/\nt|"},
		{"a folder with a ~ in its name", "file:lib", "file:~x/l~", "l|=> file:lib||node_modules/l/\nd|5.0.0||lib/node_modules/d/", "l|=> file:~x/l~||node_modules/l/\nd|5.0.0||~x/l~/node_modules/d/"},
		{"a link that isn't one", `"bundled": true`, `"bundled": true, "link": true`, "", ""},
		{"a list of null", `"dependencies": {"d": {"version": "5.0.0"}}`, `"dependencies": null`, "d|5.0.0||lib/node_modules/d/\n", ""},

		{"two links to one folder with two versions in it", `"t": {`, `"m": {"version": "file:lib", "dependencies": {"d": {"version": "5.0.1"}}}, "t": {`, "", "syntax"},
		{"two folders that differ in case", `"t": {`, `"A": {"version": "1.0.0"}, "t": {`, "", "syntax"},
		{"a name that starts with a period", `"d": {`, `".d": {`, "", "syntax"},
		{"a name with a slash", `"d": {`, `"d/e": {`, "", "syntax"},
		{"a name of 1,011 bytes, 1,025 with its folder", `"al": {`, `"` + long(1011) + `": {`, "", "syntax"},
		{"a name that is too long in its folder", `"@s/b": {`, `"` + long(997) + `": {`, "", "syntax"},
		{"a folder of 1,025 bytes outside", `"file:lib", "dependencies": {"d"`, `"file:../lib", "dependencies": {"` + long(1004) + `"`, "", "syntax"},
		{"an entry of null", `{"version": "5.0.0"}`, "null", "", "syntax"},
		{"a list of packages", "\"dependencies\": {\n    \"a\"", "\"dependencies\": [], \"x\": {\n    \"a\"", "", "syntax at line 3"},
		{"a from with no version", `"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, `"from": "github:x/a"`, "", "syntax"},
		{"a resolved with no version", `"version": "1.0.0", `, "", "", "syntax"},
		{"a from of a folder", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}"`, `"from": "file:../a"`, "", "syntax"},
		{"a from of another package", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}"`, `"from": "npm:b@2.0.0"`, "", "syntax"},
		{"a from with no scheme", `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "{sha512}"`, `"from": "x/a"`, "", "syntax"},
		{"a folder for a resolved", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "file:a", "", "syntax"},
		{"an alias without a version", "npm:@s/real@4.0.0", "npm:@s/real", "", "syntax"},
		{"an alias without a scope and a version", "npm:@s/real@4.0.0", "npm:real", "", "syntax"},
		{"an alias with an empty version", `npm:@s/real@4.0.0", "resolved": "https://registry.npmjs.org/@s/real/-/real-4.0.0.tgz"`, `npm:@s/real@"`, "", "syntax"},
		{"an alias with a range", "npm:@s/real@4.0.0", "npm:@s/real@^4.0.0", "", "syntax"},
		{"an alias that is no name", "npm:@s/real@4.0.0", "npm:.real@4.0.0", "", "syntax"},
		{"git with a hash", `"from": "g@github:x/g"`, `"integrity": "{sha512}"`, "", "syntax"},
		{"git with a hash and a from", `"from": "g@github:x/g"`, `"from": "g@github:x/g", "integrity": "{sha512}"`, "", "syntax"},
		{"git with a resolved", `"from": "g@github:x/g"`, `"resolved": "https://registry.npmjs.org/g/-/g-1.0.0.tgz"`, "", "syntax"},
		{"a tarball with a resolved", `t.tgz", "integrity"`, `t.tgz", "resolved": "https://registry.npmjs.org/t/-/t-1.0.0.tgz", "integrity"`, "", "syntax"},
		{"a tarball with a from", `t.tgz", "integrity"`, `t.tgz", "from": "github:x/t", "integrity"`, "", "syntax"},
		{"a folder with a resolved", `"file:lib"`, `"file:lib", "resolved": "https://registry.npmjs.org/l/-/l-1.0.0.tgz"`, "", "syntax"},
		{"a folder with a from", `"file:lib"`, `"file:lib", "from": "github:x/l"`, "", "syntax"},
		{"a folder without file:", "file:lib", "../lib", "", "syntax"},
		{"an absolute folder", "file:lib", "file:/lib", "", "syntax"},
		{"a folder at home", "file:lib", "file:~/lib", "", "syntax"},
		{"a folder at home, written in another way", "file:lib", "file:x/../../~/lib", "", "syntax"},
		{"the home folder", "file:lib", "file:~", "", "syntax"},
		{"a folder on a drive", "file:lib", "file:C:/lib", "", "syntax"},
		{"a folder with a : in its name", "file:lib", "file:x:y", "", "syntax"},
		{"a folder with a backslash", "file:lib", `file:lib\\x`, "", "syntax"},
		{"a version with the sign of a range", `"version": "3.0.0"`, `"version": "~3.0.0"`, "", "syntax"},
		{"a version of 1,025 bytes", `"5.0.0"`, `"` + long(1025) + `"`, "", "syntax"},
	})
}

// TestNPMLock2: version 2 has both lists. A package comes from packages, and one that it lacks from dependencies. What is
// nested below a link lies in the folder that packages names (#952).
func TestNPMLock2(t *testing.T) {
	sample{"npm", NPMLock, `{
  "lockfileVersion": 2,
  "packages": {
    "": {},
    "lib": {},
    "node_modules/a": {"version": "1.0.0"},
    "node_modules/l": {"resolved": "lib", "link": true}
  },
  "dependencies": {
    "a": {"version": "9.9.9", "dependencies": {"b": {"version": "2.0.0"}}},
    "l": {"version": "file:elsewhere", "dependencies": {"c": {"version": "3.0.0"}}},
    "only": {"version": "4.0.0"}
  }
}
`, `a|1.0.0||node_modules/a/
l|=> file:lib||node_modules/l/
b|2.0.0||node_modules/a/node_modules/b/
c|3.0.0||lib/node_modules/c/
only|4.0.0||node_modules/only/
`}.check(t, []change{
		{"packages has it too", `"node_modules/l": {`, `"node_modules/a/node_modules/b": {"version": "2.0.1"}, "node_modules/l": {`, "l|=> file:lib||node_modules/l/\nb|2.0.0||node_modules/a/node_modules/b/\n",
			"b|2.0.1||node_modules/a/node_modules/b/\nl|=> file:lib||node_modules/l/\n"},
		{"version 3 with dependencies", `"lockfileVersion": 2`, `"lockfileVersion": 3`, "", ""},
		{"a hash in dependencies", `{"b": {"version": "2.0.0"}}`, `{"b": {"version": "2.0.0", "integrity": "{sha512}"}}`, "b|2.0.0|", "b|2.0.0|{sha512}"},
		{"such a hash below a package with a shrinkwrap of its own", `{"version": "1.0.0"},
    "node_modules/l": {"resolved": "lib", "link": true}
  },
  "dependencies": {
    "a": {"version": "9.9.9", "dependencies": {"b": {"version": "2.0.0"}}}`, `{"version": "1.0.0", "hasShrinkwrap": true},
    "node_modules/l": {"resolved": "lib", "link": true}
  },
  "dependencies": {
    "a": {"version": "9.9.9", "dependencies": {"b": {"version": "2.0.0", "integrity": "{sha512}"}}}`, "", ""},
		{"packages has it in another case", `"node_modules/a": {`, `"node_modules/A": {`, "", "syntax"},
		{"no name in dependencies", `"l": {"version"`, `".l": {"version"`, "", "syntax"},
	})
}

// TestNPMRequests: what a package asks for is a pin of its own, unless it is a version or a range of the package that the
// lockfile has under that name. npm 11.21.3 can take what a request names and not the entry (#952).
func TestNPMRequests(t *testing.T) {
	sample{"npm", NPMLock, `{
  "lockfileVersion": 2,
  "packages": {
    "": {"dependencies": {"a": "^1.0.0"}},
    "node_modules/a": {"version": "1.0.0"}
  },
  "dependencies": {
    "a": {"version": "1.0.0", "requires": {}}
  }
}
`, "a|1.0.0||node_modules/a/\n"}.check(t, []change{
		{"a package's request", `"version": "1.0.0"}
  },`, `"version": "1.0.0", "dependencies": {"a": "x/a"}}
  },`, "a/\n", "a/\na|=> x/a for node_modules/a\n"},
		{"the project's request", `"^1.0.0"`, `"file:a.tgz"`, "a/\n", "a/\na|=> file:a.tgz\n"},
		{"each list", `"dependencies": {"a": "^1.0.0"}}`, `"devDependencies": {"d": "x/d"}, "optionalDependencies": {"o": "x/o"}, "dependencies": {"b": "x/b", "a": "x/a"}, "peerDependencies": {"p": "x/p"}}`,
			"a/\n", "a/\np|=> x/p\na|=> x/a\nb|=> x/b\no|=> x/o\nd|=> x/d\n"},
		{"each list of an installed package", `"version": "1.0.0"}
  },`, `"version": "1.0.0", "devDependencies": {"d": "x/d"}, "optionalDependencies": {"o": "x/o"}, "peerDependencies": {"p": "x/p"}}
  },`, "a/\n", "a/\np|=> x/p for node_modules/a\no|=> x/o for node_modules/a\nd|=> x/d for node_modules/a\n"},
		{"a name in all lists", `{"a": "^1.0.0"}}`, `{"a": "x/a"}, "optionalDependencies": {"a": "x/o"}, "devDependencies": {"a": "x/a"}, "peerDependencies": {"a": "x/o"}}`,
			"a/\n", "a/\na|=> x/o\na|=> x/a\n"},
		{"an empty request and a star", `{"a": "^1.0.0"}}`, `{"b": ""}, "devDependencies": {"b": "*"}}`, "a/\n", "a/\nb|=> *\n"},
		{"the same request of the project and of two folders", `{"a": "^1.0.0"}}`, `{"a": "x/a"}}, "lib": {"dependencies": {"a": "x/a"}}, "node_modules/a/p": {"dependencies": {"a": "x/a"}}`,
			"a/\n", "a/\na|=> x/a\na|=> x/a for lib\na|=> x/a for node_modules/a/p\n"},
		{"one request for two packages", `{"a": "^1.0.0"}`, `{"a": "next", "b": "next"}`, "a/\n", "a/\na|=> next\nb|=> next\n"},
		{"a list of null", `{"a": "^1.0.0"}`, `null`, "", ""},

		// a version or a range of a package that has no entry: npm install fetches it
		{"a range for one with no entry", `{"a": "^1.0.0"}`, `{"b": "^1.0.0"}`, "a/\n", "a/\nb|=> ^1.0.0\n"},
		{"an empty request for one with no entry", `{"a": "^1.0.0"}`, `{"b": ""}`, "a/\n", "a/\nb|=> *\n"},
		{"an optional one with no entry", `"dependencies": {"a": "^1.0.0"}`, `"optionalDependencies": {"b": "^1.0.0"}`, "a/\n", "a/\nb|=> ^1.0.0\n"},
		{"a peer with no entry", `"dependencies": {"a": "^1.0.0"}`, `"peerDependencies": {"b": "^1.0.0"}`, "a/\n", "a/\nb|=> ^1.0.0\n"},
		{"a peer that isn't optional", `"dependencies": {"a": "^1.0.0"}`, `"peerDependencies": {"b": "^1.0.0"}, "peerDependenciesMeta": {"b": {"optional": false}, "c": {"optional": true}}`, "a/\n", "a/\nb|=> ^1.0.0\n"},

		// npm never fetches an optional peer for its own sake
		{"an optional peer with no entry", `"dependencies": {"a": "^1.0.0"}`, `"peerDependencies": {"b": "^1.0.0"}, "peerDependenciesMeta": {"b": {"optional": true}}`, "", ""},
		{"an optional peer for a tarball", `"dependencies": {"a": "^1.0.0"}`, `"peerDependencies": {"b": "x/b"}, "peerDependenciesMeta": {"b": {"optional": true}}`, "a/\n", "a/\nb|=> x/b\n"},
		{"an optional peer for another package", `"dependencies": {"a": "^1.0.0"}`, `"peerDependencies": {"b": "npm:c@1"}, "peerDependenciesMeta": {"b": {"optional": true}}`, "a/\n", "a/\nb|=> npm:c@1\n"},
		{"an optional peer where the entry has another package", `"dependencies": {"a": "^1.0.0"}},
    "node_modules/a": {`, `"peerDependencies": {"a": "^1.0.0"}, "peerDependenciesMeta": {"a": {"optional": true}}},
    "node_modules/a": {"name": "b", `, "a|1.0.0||node_modules/a/\n", "b|1.0.0||node_modules/a/\na|=> ^1.0.0\n"},
		{"an optional peer that is a dependency too", `{"a": "^1.0.0"}`, `{"b": "^1.0.0"}, "peerDependencies": {"b": "^1.0.0"}, "peerDependenciesMeta": {"b": {"optional": true}}`, "a/\n", "a/\nb|=> ^1.0.0\n"},
		{"an optional peer for development", `"dependencies": {"a": "^1.0.0"}`, `"devDependencies": {"b": "^1.0.0"}, "peerDependencies": {"b": "1.x"}, "peerDependenciesMeta": {"b": {"optional": true}}`, "a/\n", "a/\nb|=> ^1.0.0\n"},

		// under one name can be another package
		{"another package under the name", `"^1.0.0"`, `"npm:b@^1.0.0"`, "a/\n", "a/\na|=> npm:b@^1.0.0\n"},
		{"the package itself by an alias", `"^1.0.0"`, `"npm:a@^1.0.0"`, "", ""},
		{"an alias that the entry has", `{"a": "^1.0.0"}},
    "node_modules/a": {`, `{"a": "npm:@s/b@^1.0.0"}},
    "node_modules/a": {"name": "@s/b", `, "a|1.0.0|", "@s/b|1.0.0|"},
		{"a range where the entry has another package", `"node_modules/a": {`, `"node_modules/a": {"name": "b", `, "a|1.0.0||node_modules/a/\n", "b|1.0.0||node_modules/a/\na|=> ^1.0.0\n"},
		{"two packages under one name", `"node_modules/a": {`, `"lib/node_modules/a": {"name": "b"}, "node_modules/a": {`, "a|1.0.0||node_modules/a/\n", "b|||lib/node_modules/a/\na|1.0.0||node_modules/a/\na|=> ^1.0.0\n"},
		{"two packages under one name and a third time the first", `"node_modules/a": {`, `"lib/node_modules/a": {}, "node_modules/x/node_modules/a": {}, "node_modules/a": {"name": "b", `,
			"a|1.0.0||node_modules/a/\n", "a|||lib/node_modules/a/\nb|1.0.0||node_modules/a/\na|||node_modules/x/node_modules/a/\na|=> ^1.0.0\n"},
		{"the name in a link's entry, which npm doesn't read", `{"a": "^1.0.0"}},
    "node_modules/a": {"version": "1.0.0"}`, `{"a": "npm:b@1"}}, "lib": {},
    "node_modules/a": {"name": "b", "resolved": "lib", "link": true}`, "a|1.0.0||node_modules/a/\n", "a|=> file:lib||node_modules/a/\na|=> npm:b@1\n"},
		{"a folder of the name that is no package's own", `{"a": "^1.0.0"}}`, `{"p": "^1.0.0"}}, "p": {}, "node_modules/a/p": {}`, "a/\n", "a/\np|=> ^1.0.0\n"},

		{"an entry for the project's node_modules", `"node_modules/a": {`, `"node_modules": {}, "node_modules/a": {`, "", "syntax"},
		{"an entry for a package's node_modules", `"node_modules/a": {`, `"node_modules/a/node_modules": {}, "node_modules/a": {`, "", "syntax"},
		{"an entry with nearly such a name", `"node_modules/a": {`, `"xnode_modules": {}, "node_modules/a": {`, "", ""},
		{"a package outside", `"node_modules/a": {`, `"../x/node_modules/a": {}, "node_modules/a": {`, "a|", "a\na|"},
		{"a package outside with a shrinkwrap", `"node_modules/a": {`, `"../x/node_modules/a": {"hasShrinkwrap": true}, "node_modules/a": {`, "", "syntax"},
		{"a request for no name", `{"a": "^1.0.0"}`, `{".a": "^1.0.0"}`, "", "syntax"},
		{"a request of a number", `"^1.0.0"`, `1`, "", "syntax at line 4"},
		{"a list of requests", `{"a": "^1.0.0"}`, `["a"]`, "", "syntax at line 4"},
		{"a number for optional", `"dependencies": {"a": "^1.0.0"}`, `"peerDependenciesMeta": {"b": {"optional": 1}}`, "", "syntax at line 4"},

		// beside packages npm reads no requires, and takes no entry of dependencies for the answer to a request
		{"a request in requires", `"requires": {}`, `"requires": {"b": "x/b"}`, "", ""},
		{"an entry in dependencies only", `"node_modules/a": {`, `"lib": {`, "a/\n", "a/\na|=> ^1.0.0\n"},
		{"a truth for requires", `"requires": {}`, `"requires": true`, "", "syntax at line 8"},
	})
	sample{"npm", NPMLock, `{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {"version": "1.0.0", "requires": {"b": "x/b", "n": "^1.0.0"}, "dependencies": {"n": {"version": "1.0.0"}}}
  }
}
`, "a|1.0.0||node_modules/a/\nn|1.0.0||node_modules/a/node_modules/n/\nb|=> x/b for node_modules/a\n"}.check(t, []change{
		{"a request of a package in it", `{"n": {`, `{"n": {"requires": {"b": "x/b"}, `, "for node_modules/a\n", "for node_modules/a\nb|=> x/b for node_modules/a/node_modules/n\n"},
		{"a range for one with no entry in version 1", `"n": "^1.0.0"`, `"m": "^1.0.0"`, "for node_modules/a\n", "for node_modules/a\nm|=> ^1.0.0 for node_modules/a\n"},
		{"an alias in version 1", `"n": "^1.0.0"`, `"n": "npm:d@^1.0.0"`, "for node_modules/a\n", "for node_modules/a\nn|=> npm:d@^1.0.0 for node_modules/a\n"},
		{"an alias that the entry has in version 1", `"n": "^1.0.0"}, "dependencies": {"n": {"version": "`, `"n": "npm:d@^1.0.0"}, "dependencies": {"n": {"version": "npm:d@`, "n|1.0.0|", "d|1.0.0|"},
		{"a package in one folder that asks for two things", `{"n": {"version": "1.0.0"}}`, `{"n": {"version": "1.0.0"}, "l": {"version": "file:l", "dependencies": {"x": {"requires": {"b": "x/1"}}}}, "m": {"version": "file:l", "dependencies": {"x": {"requires": {"b": "x/2"}}}}}`,
			"n|1.0.0||node_modules/a/node_modules/n/\nb|=> x/b for node_modules/a\n", "l|=> file:l||node_modules/a/node_modules/l/\nx|||l/node_modules/x/\nm|=> file:l||node_modules/a/node_modules/m/\nn|1.0.0||node_modules/a/node_modules/n/\n" +
				"b|=> x/b for node_modules/a\nb|=> x/1 for l/node_modules/x\nb|=> x/2 for l/node_modules/x\n"},
		{"a package in one folder that asks for one thing twice", `{"n": {"version": "1.0.0"}}`, `{"n": {"version": "1.0.0"}, "l": {"version": "file:l", "dependencies": {"x": {"requires": {"b": "x/1"}}}}, "m": {"version": "file:l", "dependencies": {"x": {"requires": {"b": "x/1"}}}}}`,
			"n|1.0.0||node_modules/a/node_modules/n/\nb|=> x/b for node_modules/a\n", "l|=> file:l||node_modules/a/node_modules/l/\nx|||l/node_modules/x/\nm|=> file:l||node_modules/a/node_modules/m/\nn|1.0.0||node_modules/a/node_modules/n/\n" +
				"b|=> x/b for node_modules/a\nb|=> x/1 for l/node_modules/x\n"},
		{"a request for no name in version 1", `"b": "x/b"`, `".b": "x/b"`, "", "syntax"},
		{"packages of null", `"lockfileVersion": 1,`, `"lockfileVersion": 1, "packages": null,`, "", ""},
		{"packages with nothing in it", `"lockfileVersion": 1,`, `"lockfileVersion": 1, "packages": {},`, "b|=> x/b for node_modules/a\n", ""},
	})
	for _, c := range []struct {
		has, want string // the package under the name b, and the pin of a request for it
		requests  []string
	}{
		{"b", "b|=> %s\n", []string{
			"https://e.example/b.tgz", "HTTP://e.example/b", "git+ssh://git@github.com/x/b.git#v1", "git://e.example/b", "github:x/b", "x/b", "x/b#semver:^1.0.0", "git@github.com:x/b.git", "gist:0123",
			"file:../b", "FILE:b", "../b", "./b", ".b", "..", "/b", "~/b", "C:b", "b.tgz", "b.TAR.GZ", "1.0.0-b.tar", "workspace:*",
			// tags, one of them in an alias
			"latest", "next-14", "npm:c@latest", "1.0rc1", "x.1", "1.x.0", "1.x.x.x", "1.0.0.x", "1.0.0-a..b", "~~1.0.0", "9007199254740992.0.0", "1.0.0-" + strings.Repeat("a", 251), strings.Repeat("a", 1021),
			// ranges and aliases that the pattern leaves out, and texts that npm refuses
			"1000000000000000.0.0", "01.0.0", "1.0.0-", "1.0.0+b", ">=1.0.0 || next", "1.0.0 ", "1|2", "npm:c", "npm:c1", "npm:.c@1.0.0", "npm:npm:c@1.0.0", " npm:c@1.0.0", "xnpm:c@1.0.0",
		}},
		{"b", "", []string{
			"", "*", "x", "X", "1", "1.10", "1.10.0", "100000000000000.0.0", "1.x", "1.X", "1.*", "1.2.x", "1.2.X", "1.2.*", "1.x.x", "1.X.X", "1.*.*", "1.0.0-rc.1", "1.0.0--0.x-y", "1.0.0-" + strings.Repeat("a", 250),
			"v1", "^1.0.0", "~1.2", "~>1.2", "~> 1.2", "=1.0.0", ">1", ">=1", "<1", "<=1", "^v1", " 1.0.0", "1.0.0 - 2.0.0", ">=1 <2", "1||2", "1 || 2", "1 ||2", "~1.2 || >=3.0.0-rc.1 <4 || 5.x",
		}},
		{"c", "", []string{"npm:c@^1.0.0", "NPM:c@1.0.0", "npm:c@1 || 2"}},
		{"@s/c", "", []string{"npm:@s/c@1.0.0"}},
		// the last three could each look like the request of another package
		{"b", "syntax", []string{"https://e.example/\u0001", "^1.0.0\n", strings.Repeat("a", 1022), "x/b for lib", "x/b for ", "x/b for"}},
	} {
		for _, r := range c.requests {
			request, _ := json.Marshal(r)
			want := c.want
			if want != "syntax" {
				want = c.has + "|||node_modules/b/\n" + strings.Replace(want, "%s", r, 1)
			}
			ps, err := NPMLock(fmt.Appendf(nil, `{"lockfileVersion":3,"packages":{"":{"dependencies":{"b":%s}},"node_modules/b":{"name":%q}}}`, request, c.has))
			if got := show("npm", ps, err); got != want {
				t.Errorf("%q gives %q, want %q", r, got, want)
			}
		}
	}
}

// TestNPMSources: a pin has a hash only where npm checks it. So the sources are those that npm fetches as a tarball, or
// as a folder, those that it takes for git or for another package's name, and those that it reads in another way than
// they look (#952).
func TestNPMSources(t *testing.T) {
	for want, sources := range map[string][]string{
		"foo|1.0.0 => %s|{sha512}|node_modules/foo/\n": {
			"file:foo-1.0.0.tgz", "file:../foo.tgz", "file:foo", "file:", "https://e.example/", "https://e.example/foo?", "https://e.example/foo#", "https://e-1_x.example/foo",
			"https://e.example", "https://e.example/foo.tgz", "http://e.example/foo.tgz", "https://e.example:8443/foo", "https://e.example:/foo", "https://u:p@e.example/foo", "https://[::1]:4873/foo.tgz",
			"https://@e.example/foo", "https://e.example:65535/foo", "https://[2001:DB8::ab:1.2.3.4]/foo", "https://e.example/b@github.com/x/foo", "https://e.example?b@github.com/x/foo", "https://e.example#b@github.com/x/foo",
			"https://e.example/x...y/.z/foo", "https://e.example?x", "https://e.example#x", "https://e.example/\u00a0b", "https://github.com/x/foo/tree\u00a0",
			"https://github.com/x/foo/archive/v1.tar.gz", "https://github.com/x/foo/releases/download/v1/foo.tgz", "https://codeload.github.com/x/foo/tar.gz/v1",
			"https://github.com./x/foo", "https://github.com//x/foo", "https://notgithub.com/x/foo", "https://e.example/github.com/x/foo", "https://github.com@e.example/x/foo",
			"http://gitlab.com/x/foo", "https://gitlab.com/x/foo/-/archive/v1/foo-v1.tar.gz", "https://gitlab.com/x/foo/repository/archive.tar.gz?ref=v1",
			"https://bitbucket.org/x/foo/get/v1.tar.gz", "https://gist.github.com/x/0123/raw/foo.tgz", "https://git.sr.ht/~x/foo/archive/v1.tar.gz",
			"http://bitbucket.org/x/foo", "http://gist.github.com/x/0123", "http://git.sr.ht/~x/foo",
		},
		"foo|1.0.0 => %s||node_modules/foo/\n": {
			"git+ssh://git@github.com/x/foo.git#0123", "git+https://github.com/x/foo.git", "git+http://e.example/x/foo.git", "git+file:///x/foo.git", "git+rsync://e.example/x/foo.git", "git+ftp://e.example/x/foo.git",
			"git://github.com/x/foo.git", "github:x/foo", "gitlab:x/foo", "bitbucket:x/foo", "gist:0123",
			"https://github.com/x/foo", "https://github.com/x/foo/", "https://github.com/x/foo.git#v1", "https://github.com/x/foo.tgz", "https://github.com/x/foo/tree/v1", "http://github.com/x/foo",
			"https://www.github.com/x/foo", "https://GitHub.com/x/foo", "https://github.com:443/x/foo", "https://u:p@github.com/x/foo", "https://e.example@github.com/x/foo",
			"https://github.com/x/foo?a=/archive/b", "https://github.com/x/foo#/archive/b",
			"https://gitlab.com/x/foo", "https://gitlab.com/x/y/foo.tgz", "https://gitlab.com/-/foo",
			"https://bitbucket.org/x/foo", "https://bitbucket.org/x/foo/downloads/foo.tgz", "https://gist.github.com/x/0123", "https://git.sr.ht/~x/foo",
			// npm fetches these after all, and checks them. The pin still has no hash, which is the safe side
			"https://github.com", "https://github.com/x", "https://github.com/x/.git", "https://gitlab.com/x", "https://bitbucket.org/x", "https://git.sr.ht/~x",
		},
		"syntax": {
			"foo", "x/foo", "../foo", "./foo", "/foo", "~/foo", "foo-1.0.0.tgz", "C:/foo", "git@github.com:x/foo.git", "File:foo", "HTTPS://e.example/foo.tgz", "bundled", "file", "git",
			// schemes that npm doesn't write. For npm: it takes another package, for ssh: a git repository, and it fails on the rest
			"npm:foo@1.0.0", "npm:evil@1.0.0", "ftp://e.example/foo.tgz", "git+x://e.example/foo.git", "ssh://git@github.com/x/foo.git",
			"https:", "https:e.example/foo", "https:/e.example/foo", "https:///e.example/foo", "https://", "https://:80/foo", `https://e.example\foo`, `https:\\e.example\foo`,
			"https:/https://e.example/foo", `https://e.example\@github.com/x/foo`, "https://e x@github.com/x/foo", "https://[]/foo", `https://e.example/a\foo`,
			"https://e.example/a b", "https://e.example/foo.tgz ", " https://e.example/foo.tgz", "https://e.example/a\tb",
			"https://e.example/a/../b", "https://e.example/a/..", "https://e.example/./b", "https://github.com/x/foo/%2e%2e/archive/b", "https://github.com/x/.%2E/archive/b",
			"https://e.example:65536/foo", "https://e.example:x/foo", "https://git%68ub.com/x/foo", "https://github\u3002com/x/foo", "https://g\u0131thub.com/x/foo", "https://[::1/foo",
			"https://e.example/\u0001",
		},
	} {
		for _, s := range sources {
			resolved, _ := json.Marshal(s)
			ps, err := NPMLock(fmt.Appendf(nil, `{"lockfileVersion":3,"packages":{"node_modules/foo":{"version":"1.0.0","resolved":%s,"integrity":%q}}}`, resolved, expand.Replace("{sha512}")))
			if got := show("npm", ps, err); got != expand.Replace(strings.Replace(want, "%s", s, 1)) {
				t.Errorf("%q gives %q, want %q", s, got, want)
			}
		}
	}
}

// TestInstalled: what the package.json of an installed package says of itself (#1068). npm, yarn and pnpm take a file with much that is wrong in it.
func TestInstalled(t *testing.T) {
	for _, r := range []struct{ name, text, is, commands string }{
		{"one command", `{"name": "a", "version": "1.0.0", "bin": "./bin/a.js", "scripts": {"x": 1}}`, "a 1.0.0", "a=bin/a.js"},
		{"one command of a package with a scope", `{"name": "@s/a", "version": "1.0.0", "bin": "a.js"}`, "@s/a 1.0.0", "a=a.js"},
		{"more", `{"name": "a", "version": "1.0.0", "bin": {"x": "x.js", "@s/y": "./lib/../y.js"}}`, "a 1.0.0", "x=x.js y=y.js"},
		{"none", `{"name": "a", "version": "1.0.0"}`, "a 1.0.0", ""},
		{"no version", `{"name": "a"}`, "a ", ""},
		{"a version that is no text", `{"version": {"x": "1.0.0"}}`, " ", ""},
		{"commands that are no text", `{"version": "1", "bin": {"x": 1, "y": "y.js"}}`, " 1", "y=y.js"},
		{"files that begin with / or ..", `{"version": "1", "bin": {"x": "/x.js", "y": "../../y.js"}}`, " 1", "x=x.js y=y.js"},
		{"two names for one command", `{"version": "1", "bin": {"x": "x.js", "a/x": "a.js", "b/x": "x.js"}}`, " 1", "x=a.js x=x.js x=x.js"},
		{"commands in a list", `{"version": "1", "bin": ["x.js"]}`, " 1", ""},
		{"a name twice", `{"version": "1", "version": "2"}`, " 2", ""},
		{"a byte order mark", "\ufeff" + `{"version": "1"}`, " 1", ""},
		{"a byte that is no UTF-8", "{\"version\": \"1\", \"x\": \"\xff\"}", " 1", ""},
		{"no JSON", `{"version": "1"`, " ", "not read"},
		{"a list", `["1"]`, " ", "not read"},
		{"nothing", "", " ", "not read"},
	} {
		m, ok := Installed([]byte(r.text))
		var all []string
		for name, files := range m.Commands {
			for _, file := range files {
				all = append(all, name+"="+file)
			}
		}
		slices.Sort(all)
		got := strings.Join(all, " ")
		if !ok {
			got = "not read"
		}
		if is := m.Name + " " + m.Version; is != r.is || got != r.commands {
			t.Errorf("%s: %q, %q; want %q, %q", r.name, is, got, r.is, r.commands)
		}
	}
}

// TestHas: the commands of an installed package, each with its file (#1068). All files of a directory can be some.
func TestHas(t *testing.T) {
	for _, r := range []struct {
		name, text, command, file string
		want                      bool
	}{
		{"its name", `{"name": "a", "bin": "a.js"}`, "a", "a.js", true},
		{"another name", `{"name": "a", "bin": "a.js"}`, "b", "a.js", false},
		{"another file", `{"name": "a", "bin": "a.js"}`, "a", "b.js", false},
		{"no file", `{"name": "a", "bin": {"b": 1}}`, "b", "", false},
		{"no command, and no file", `{"name": "a"}`, "b", "", false},
		{"in a directory", `{"directories": {"bin": "./cli"}}`, "x.js", "cli/x.js", true},
		{"below it", `{"directories": {"bin": "cli/"}}`, "x.js", "cli/in/x.js", true},
		{"beside it", `{"directories": {"bin": "cli"}}`, "x.js", "cli2/x.js", false},
		{"in it, by another name", `{"directories": {"bin": "cli"}}`, "x", "cli/x.js", false},
		{"the directory", `{"directories": {"bin": "cli"}}`, "cli", "cli", false},
		{"in it, and it names commands too", `{"bin": {"y": "y.js"}, "directories": {"bin": "cli"}}`, "x.js", "cli/x.js", false},
		{"no directories", `{"directories": "cli"}`, "x.js", "cli/x.js", false},
		{"in a directory that begins with ..", `{"directories": {"bin": "../cli"}}`, "x.js", "cli/x.js", true},
		{"the first of two names for it", `{"bin": {"b": "2.js", "x/b": "1.js"}}`, "b", "1.js", true},
		{"the other one", `{"bin": {"b": "2.js", "x/b": "1.js"}}`, "b", "2.js", true},
	} {
		if m, _ := Installed([]byte(r.text)); m.Has(r.command, r.file) != r.want {
			t.Errorf("%s: want %v", r.name, r.want)
		}
	}
}

// TestBundled: which other packages an installed one says are in its archive, and which it needs (#1068). npm takes both names, and true for all that it needs.
func TestBundled(t *testing.T) {
	const needs = `"dependencies": {"d": "1", "@s/c": "npm:x@1"}, "optionalDependencies": {"a": "1"}, "devDependencies": {"v": "1"}, "peerDependencies": {"p": "1"}`
	for _, c := range []struct{ text, bundled, needs string }{
		{`{"bundleDependencies": ["b"]}`, "b", ""},
		{`{"bundledDependencies": ["b", "@s/c"]}`, "b @s/c", ""},
		{`{"bundleDependencies": true, ` + needs + `}`, "@s/c d a", "@s/c d a"},
		{`{"bundledDependencies": true, ` + needs + `}`, "@s/c d a", "@s/c d a"},
		{`{"bundleDependencies": ["d"], ` + needs + `}`, "d", "@s/c d a"},
		{`{"bundleDependencies": true}`, "", ""},
		{`{"bundleDependencies": [], "bundledDependencies": ["b"]}`, "b", ""},
		{`{"bundleDependencies": false, "bundledDependencies": ["b"]}`, "b", ""},
		{`{"bundleDependencies": ["b", 1, null, ["c"], "../c", ".c", ""]}`, "b", ""},
		{`{"bundleDependencies": []}`, "", ""},
		{`{"bundleDependencies": false, ` + needs + `}`, "", "@s/c d a"},
		{`{"bundleDependencies": {"b": "1"}}`, "", ""},
		{`{"bundleDependencies": "b"}`, "", ""},
		{`{"bundleDependencies": null}`, "", ""},
		{`{"dependencies": {"b": "1", "../c": "1", ".c": "1", "": "1", "b": "2"}}`, "", "b"},
		{`{"dependencies": ["b"], "optionalDependencies": "b"}`, "", ""},
	} {
		m, ok := Installed([]byte(c.text))
		if bundled, needs := strings.Join(m.Bundled, " "), strings.Join(m.Needs, " "); !ok || bundled != c.bundled || needs != c.needs {
			t.Errorf("%s: it has %q in its archive and needs %q, %v", c.text, bundled, needs, ok)
		}
	}
}

// TestPackageJSON: the names that a package.json depends on, each once (#952).
func TestPackageJSON(t *testing.T) {
	sample{"npm", PackageJSON, `{
  "name": "r",
  "dependencies": {"b": "^1.0.0", "@s/a": "npm:real@1.0.0"},
  "devDependencies": {"c": "*"},
  "optionalDependencies": {"d": "file:../d"},
  "peerDependencies": {"b": "1", "e": "1"},
  "x": {"y": "1"}
}
`, "@s/a||||direct\nb||||direct\nc||||direct\nd||||direct\ne||||direct\n"}.check(t, []change{
		{"no list", "{\n  \"name\": \"r\",\n  \"dependencies\": {\"b\": \"^1.0.0\", \"@s/a\": \"npm:real@1.0.0\"},\n", "{\n  \"dependencies\": null,\n", "@s/a||||direct\n", ""},
		{"a list in another case", `"devDependencies"`, `"DevDependencies"`, "c||||direct\n", ""},
		{"the value of a name isn't read", `"c": "*"`, `"c": {"x": [1]}`, "", ""},
		{"a name of 1,024 bytes", `"c": "*"`, `"` + long(1024) + `": "*"`, "c||||direct\nd||||direct\ne||||direct\n", "d||||direct\ne||||direct\n" + long(1024) + "||||direct\n"},

		{"a name twice", `"c": "*"`, `"c": "*", "c": "*"`, "", "syntax at line 4"},
		{"a list twice", `"x": {`, `"dependencies": {`, "", "syntax at line 7"},
		{"a list of names", `{"c": "*"}`, `["c"]`, "", "syntax at line 4"},
		{"no name", `"c": "*"`, `"c d": "*"`, "", "syntax"},
		{"a name that starts with a period", `"c": "*"`, `"../c": "*"`, "", "syntax"},
		{"a name of 1,025 bytes", `"c": "*"`, `"` + long(1025) + `": "*"`, "", "syntax"},
		{"a byte order mark", "{\n  \"name\": \"r\"", "\ufeff{\n  \"name\": \"r\"", "", "syntax at line 1"},
		{"the end is cut off", "\"1\"}\n}\n", "", "", "syntax at line 7"},
	})
}

// TestRealLockfiles: NPMLock's pins of three real lockfiles are the packages that a Python script reads in the same
// bytes: path, name, version, source and hash. So are the requests that are pins (#952).
//
// npm 11.21.3 made the files from one project, with "npm install --package-lock-only --lockfile-version=" 1, 2 and 3.
// Its package.json is the "" entry of version 3's packages. packages/a is a workspace, lnk a folder with a dependency on
// is-odd 2.0.0, and local-1.0.0.tgz a tarball that bundles a package inner.
func TestRealLockfiles(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	for name, pins := range map[string]int{"npm-v1.json": 40, "npm-v2.json": 44, "npm-v3.json": 44} { // version 1 has no request of the project
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(python, "-I", "testdata/npm.py")
		cmd.Stdin, cmd.Stderr = bytes.NewReader(b), os.Stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(name, err)
		}
		ps, err := NPMLock(b)
		got, want := strings.SplitAfter(show("npm", ps, err), "\n"), strings.SplitAfter(string(out), "\n")
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s gives\n%s\nand Python reads\n%s", name, strings.Join(got, ""), strings.Join(want, ""))
		}
		if len(ps) != pins {
			t.Errorf("%s: %d pins, want %d", name, len(ps), pins)
		}
		for _, kind := range []string{"is-even|1.0.0|sha512-", "=> git+ssh://", "=> file:local-1.0.0.tgz|sha512-", "lnk|=> file:lnk||", "@ws/a|=> file:packages/a||", "inner|1.2.3 => bundled||"} {
			if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, kind) }) {
				t.Errorf("%s has no pin like %s", name, kind)
			}
		}
	}
}

// #35: what a lockfile says beside its pins: npm goes by it, so a change of it is named by the package that says it and the one that it
// is about. Who needs a package and what is only for people is left out, and so is what a pin has.
func TestNPMRest(t *testing.T) {
	const packages = `{
  "name": "r", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "r", "version": "1.0.0", "bundleDependencies": ["b"], "dependencies": {"a": "^1.0.0", "b": "1"}, "engines": {"node": ">=20"}},
    "node_modules/a": {"version": "1.0.0", "integrity": "{sha512}", "license": "MIT", "bin": {"a": "a.js"}, "dependencies": {"c": "^2.0.0"},
      "peerDependencies": {"p": "3"}, "peerDependenciesMeta": {"p": {"optional": true}}},
    "node_modules/b": {"version": "1.0.0", "integrity": "{sha512}", "dev": true}
  }
}`
	const nested = `{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {"version": "1.0.0", "integrity": "{sha512}", "requires": {"c": "^2.0.0"},
      "dependencies": {"c": {"version": "2.0.0", "bundled": true, "optional": true, "requires": {"d": "1"}}}},
    "e": {"version": "1.0.0", "integrity": "{sha512}", "requires": {"f": "1"}}
  }
}`
	type edit struct{ name, text, old, new, want string }
	var keys []edit // of an entry: those that say nothing here, and those with names
	for _, key := range []string{`"name": "x"`, `"resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"`, `"link": false`, `"devOptional": true`, `"extraneous": true`, `"funding": {"url": "https://a.test"}`, `"deprecated": "old"`} {
		keys = append(keys, edit{key, packages, `"dev": true`, `"dev": true, ` + key, ""})
	}
	for _, key := range []string{`"devDependencies": {"z": "1"}`, `"optionalDependencies": {"z": "1"}`, `"peerDependencies": {"z": "1"}`, `"peerDependenciesMeta": {"z": {"optional": true}}`} {
		keys = append(keys, edit{key, packages, `"dev": true`, `"dev": true, ` + key, "node_modules/b/z"})
	}
	for _, c := range append(keys, []edit{
		{"nothing", packages, "", "", ""},
		{"spaces, and names in another order", packages, `"a": "^1.0.0", "b": "1"`, `"b":"1","a":"^1.0.0"`, ""},
		{"the project's version", packages, `"name": "r", "version": "1.0.0", "bundle`, `"name": "r", "version": "2.0.0", "bundle`, ""},
		{"the file's version", packages, `"name": "r", "version": "1.0.0", "lock`, `"name": "r", "version": "2.0.0", "lock`, ""},
		{"who needs a package", packages, `, "dev": true`, `, "peer": true`, ""},
		{"a licence", packages, "MIT", "ISC", ""},
		{"engines", packages, ">=20", ">=22", ""},
		{"a hash", packages, `"1.0.0", "integrity": "{sha512}", "dev"`, `"1.0.0", "integrity": "{sha384}", "dev"`, ""},
		{"what the project bundles", packages, `["b"]`, `["a", "b"]`, "/"},
		{"what the project asks for", packages, `"^1.0.0", "b"`, `"^2.0.0", "b"`, "/a"},
		{"that it asks for one more", packages, `"b": "1"}`, `"b": "1", "z": "1"}`, "/z"},
		{"the list that a name is in", packages, `"dependencies": {"a": "^1.0.0", "b": "1"}`, `"dependencies": {"a": "^1.0.0"}, "devDependencies": {"b": "1"}`, "/b"},
		{"what a package asks for", packages, "^2.0.0", "*", "node_modules/a/c"},
		{"an optional peer", packages, `{"optional": true}`, `{"optional": false}`, "node_modules/a/p"},
		{"its commands", packages, "a.js", "b.js", "node_modules/a/"},
		{"a name that nobody knows", packages, `"dev": true`, `"dev": true, "x": 1`, "node_modules/b/"},
		{"one of the file", packages, `"requires": true`, `"requires": false`, "/"},
		{"the file's form", packages, `"lockfileVersion": 3`, `"lockfileVersion": 2`, "/"},
		{"a requires", nested, `"^2.0.0"`, `"*"`, "node_modules/a/c"},
		{"a nested one", nested, `"d": "1"`, `"d": "2"`, "node_modules/a/node_modules/c/d"},
		{"one beside it", nested, `"f": "1"`, `"f": "2"`, "node_modules/e/f"},
		{"a bundled package", nested, `"bundled": true`, `"bundled": false`, "node_modules/a/node_modules/c/"},
		{"who needs a nested package", nested, `"optional": true`, `"optional": false`, ""},
	}...) {
		if c.old != "" && strings.Count(c.text, c.old) != 1 {
			t.Fatalf("%s: the text has %q %d times", c.name, c.old, strings.Count(c.text, c.old))
		}
		var rests [2]map[[2]string]string
		for i, text := range []string{c.text, strings.Replace(c.text, c.old, c.new, 1)} {
			b := []byte(expand.Replace(text))
			if _, err := NPMLock(b); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			var err error
			if rests[i], err = NPMRest(b); err != nil || len(rests[i]) == 0 {
				t.Fatalf("%s: %v, %v", c.name, rests[i], err)
			}
		}
		var got []string
		for _, rest := range rests {
			for at := range rest {
				if rests[0][at] != rests[1][at] {
					got = append(got, at[0]+"/"+at[1])
				}
			}
		}
		slices.Sort(got)
		if got := strings.Join(slices.Compact(got), " "); got != c.want {
			t.Errorf("%s: %q changed, want %q", c.name, got, c.want)
		}
	}
}

// #35: the longest path of a nested package that NPMLock takes is read here as well.
func TestNPMRestLongPath(t *testing.T) {
	for n, ok := range map[int]bool{maxText - 1: true, maxText: false} {
		var text strings.Builder
		text.WriteString(`{"lockfileVersion": 1`)
		left, depth := n, 0
		for ; left > 0; depth++ {
			name := min(left-len("node_modules/"), 200) // npm's longest is 214
			if rest := left - len("node_modules/") - name - 1; rest > 0 && rest <= len("node_modules/") {
				name -= len("node_modules/")
			}
			fmt.Fprintf(&text, `, "dependencies": {"%s": {"version": "1.0.0"`, strings.Repeat("a", name))
			left -= len("node_modules/") + name + 1
		}
		text.WriteString(strings.Repeat("}}", depth) + "}")
		b := []byte(text.String())
		_, lock := NPMLock(b)
		if _, rest := NPMRest(b); (lock == nil) != ok || (rest == nil) != ok {
			t.Errorf("%d bytes: NPMLock %v, NPMRest %v", n, lock, rest)
		}
	}
}
