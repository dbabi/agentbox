package depdiff

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depcheck"
)

// sha is the hash with this number, as uv and pip write it.
func sha(n string) string { return fmt.Sprintf("sha256:%064s", n) }

// tables is a file with one [[package]] for each entry: a name, a version and the numbers of hashes, "-" for a file with none, or TOML as it is.
func tables(head string, entry func(name, version string, hashes []string) string, entries []string) string {
	for _, e := range entries {
		if f := strings.Fields(e); !strings.Contains(e, "=") {
			e = fmt.Sprintf("name = %q\nversion = %q\n", f[0], f[1]) + entry(f[0], f[1], f[2:])
		}
		head += "\n[[package]]\n" + e
	}
	return head
}

// cargoLock is a Cargo.lock. A crate with no hash is one of crates.io too.
func cargoLock(entries ...string) string {
	return tables("version = 4\n", func(_, _ string, hashes []string) string {
		s := "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
		if hashes[0] != "-" {
			s += fmt.Sprintf("checksum = \"%064s\"\n", hashes[0])
		}
		return s
	}, entries)
}

// uvLock is a uv.lock, with one wheel of PyPI for each hash.
func uvLock(entries ...string) string {
	return tables("version = 1\nrequires-python = \">=3.14\"\n", func(name, version string, hashes []string) string {
		s := "source = { registry = \"https://pypi.org/simple\" }\nwheels = [\n"
		for i, h := range hashes {
			s += fmt.Sprintf("    { url = \"https://files.pythonhosted.org/packages/%s-%s-%d-py3-none-any.whl\"", name, version, i+1)
			if h != "-" {
				s += fmt.Sprintf(", hash = %q", sha(h))
			}
			s += " },\n"
		}
		return s + "]\n"
	}, entries)
}

var reHashes = regexp.MustCompile(` #([0-9])`)

// lines is a requirements file. A " #1" in a line is the hash with this number.
func lines(lines ...string) string {
	return reHashes.ReplaceAllString(strings.Join(lines, "\n")+"\n", " --hash="+sha("0")[:len(sha("0"))-1]+"$1")
}

// #969: what changes in a Cargo.lock, a uv.lock or a requirements file, each as the only file of a project.
func TestPinsOfAFile(t *testing.T) {
	const cargo, uv, pip = "Cargo.lock", "uv.lock", "requirements.txt"
	const same = "routine (same pins): python requirements.txt, requirements.txt\n"
	const noHashes = "changed, direct (the file has no hashes): python "
	git := "name = \"a\"\nversion = \"1.9.0\"\nsource = \"git+https://git.example/a#0123\"\n"
	const noVersion = "name = \"a\"\nsource = { git = \"https://git.example/a#0123\" }\n"
	wheel := func(url string) string {
		return "name = \"a\"\nversion = \"1.10.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = \"" + url + "\", hash = \"" + sha("9") + "\" }]\n"
	}
	for _, r := range []struct{ name, file, was, now, want string }{
		{"an upgrade", cargo, cargoLock("a 1.9.0 1", "b 2.0.0 2"), cargoLock("a 1.10.0 3", "b 2.0.0 2"), "routine (no code changed): cargo a 1.9.0 to 1.10.0, Cargo.lock\n"},
		{"an upgrade", uv, uvLock("a 1.9.0 1", "b 2.0.0 2"), uvLock("a 1.10.0 3", "b 2.0.0 2"), "routine (no code changed): python a 1.9.0 to 1.10.0, uv.lock\n"},
		{"an upgrade", pip, lines("a==1.9.0 #1", "b==2.0.0 #2"), lines("a==1.10.0 #3", "b==2.0.0 #2"), "routine, direct (no code changed): python a 1.9.0 to 1.10.0, requirements.txt\n"},
		{"a new package", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 1", "b 2.0.0 2"), "routine (no code changed): cargo b 2.0.0, Cargo.lock\n"},
		{"a new package", uv, uvLock("a 1.9.0 1"), uvLock("a 1.9.0 1", "b 2.0.0 2"), "routine (no code changed): python b 2.0.0, uv.lock\n"},
		{"a new package", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1", "b==2.0.0 #2"), "routine, direct (no code changed): python b 2.0.0, requirements.txt\n"},
		{"one that is gone", cargo, cargoLock("a 1.9.0 1", "b 2.0.0 2"), cargoLock("a 1.9.0 1"), "routine (removed): cargo b 2.0.0, Cargo.lock\n"},
		{"one that is gone", uv, uvLock("a 1.9.0 1", "b 2.0.0 2"), uvLock("a 1.9.0 1"), "routine (removed): python b 2.0.0, uv.lock\n"},
		{"one that is gone", pip, lines("a==1.9.0 #1", "b==2.0.0 #2"), lines("a==1.9.0 #1"), "routine (removed): python b 2.0.0, requirements.txt\n"},
		{"some hashes gone", uv, uvLock("a 1.9.0 1 2 3"), uvLock("a 1.9.0 1 3"), "routine (same pins): python uv.lock, uv.lock\n"},
		{"some hashes gone", pip, lines("a==1.9.0 #1 #2 #3"), lines("a==1.9.0 #3 #1"), same},
		{"the same hash at another address", uv, uvLock("a 1.10.0 9"), uvLock(wheel("https://x.example/a-1.10.0-py3-none-any.whl")), "routine (same pins): python uv.lock, uv.lock\n"},
		{"two checksums of a crate in another order", cargo, cargoLock("a 1.9.0 1", "a 1.9.0 2"), cargoLock("a 1.9.0 2", "a 1.9.0 1"), "routine (same pins): cargo Cargo.lock, Cargo.lock\n"},
		{"a file with no pins is gone", pip, "# none\n", gone, ""},
		{"a new folder in a file with no hashes", uv, uvLock(), uvLock("name = \"lib\"\nversion = \"0.1.0\"\nsource = { directory = \"lib\" }\n"), "routine (no code changed): python lib => file:lib, uv.lock\n"},
		{"a new folder", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 1", "name = \"lib\"\nversion = \"0.1.0\"\n"), "routine (no code changed): cargo lib => path, Cargo.lock\n"},
		{"a new folder", uv, uvLock("a 1.9.0 1"), uvLock("a 1.9.0 1", "name = \"lib\"\nversion = \"0.1.0\"\nsource = { directory = \"lib\" }\n"), "routine (no code changed): python lib => file:lib, uv.lock\n"},

		{"the lower one of two versions goes up", cargo, cargoLock("a 1.0.0 1", "a 2.0.0 2"), cargoLock("a 1.5.0 3", "a 2.0.0 2"), "routine (no code changed): cargo a 1.0.0 to 1.5.0, Cargo.lock\n"},
		{"both go up", cargo, cargoLock("a 1.9.0 1", "a 1.10.0 2"), cargoLock("a 1.10.1 3", "a 1.9.1 4"),
			"routine (no code changed): cargo a 1.10.0 to 1.10.1, Cargo.lock\nroutine (no code changed): cargo a 1.9.0 to 1.9.1, Cargo.lock\n"},
		{"the lower one is gone, and the higher one goes up", cargo, cargoLock("a 1.9.0 1", "a 1.10.0 2"), cargoLock("a 1.11.0 3"),
			"routine (no code changed): cargo a 1.10.0 to 1.11.0, Cargo.lock\nroutine (removed): cargo a 1.9.0, Cargo.lock\n"},
		{"one is gone, and there is another package", cargo, cargoLock("a 1.9.0 1"), cargoLock("b 2.0.0 2"),
			"routine (removed): cargo a 1.9.0, Cargo.lock\nroutine (no code changed): cargo b 2.0.0, Cargo.lock\n"},
		{"one with no version is gone, and the other one goes up", uv, uvLock("a 1.0 1", noVersion), uvLock("a 1.1 3"),
			"routine (no code changed): python a 1.0 to 1.1, uv.lock\nroutine (removed): python a => git+https://git.example/a#0123, uv.lock\n"},
		{"one of two sources of a version gets another hash", uv, uvLock("a 1.0 1", strings.Replace(noVersion, "\n", "\nversion = \"1.0\"\n", 1)), uvLock("a 1.0 3", strings.Replace(noVersion, "\n", "\nversion = \"1.0\"\n", 1)),
			"anomaly (same version, other hash): python a 1.0, uv.lock\n"},
		{"the higher one is gone", uv, uvLock("a 1.0 1", "a 2.0 2"), uvLock("a 1.0 1"), "routine (removed): python a 2.0, uv.lock\n"},
		{"a third version", uv, uvLock("a 1.0 1", "a 2.0 2"), uvLock("a 0.9 3", "a 1.0 1", "a 2.0 2"), "routine (no code changed): python a 0.9, uv.lock\n"},
		{"the lower one goes down", cargo, cargoLock("a 1.10.0 1", "a 2.0.0 2"), cargoLock("a 1.9.0 3", "a 2.0.0 2"), "anomaly (downgrade): cargo a 1.10.0 to 1.9.0, Cargo.lock\n"},
		{"the lower one goes down", uv, uvLock("a 1.10 1", "a 2.0 2"), uvLock("a 1.9 3", "a 2.0 2"), "anomaly (downgrade): python a 1.10 to 1.9, uv.lock\n"},
		{"one gets another hash, and the other one goes up", uv, uvLock("a 1.0 1", "a 2.0 2"), uvLock("a 1.0 3", "a 2.1 4"),
			"anomaly (same version, other hash): python a 1.0, uv.lock\nroutine (no code changed): python a 2.0 to 2.1, uv.lock\n"},

		{"a downgrade", cargo, cargoLock("a 1.10.0 1"), cargoLock("a 1.9.0 2"), "anomaly (downgrade): cargo a 1.10.0 to 1.9.0, Cargo.lock\n"},
		{"a downgrade", uv, uvLock("a 1.10.0 1"), uvLock("a 1.9.0 2"), "anomaly (downgrade): python a 1.10.0 to 1.9.0, uv.lock\n"},
		{"a downgrade", pip, lines("a==1.10.0 #1"), lines("a==1.9.0 #2"), "anomaly, direct (downgrade): python a 1.10.0 to 1.9.0, requirements.txt\n"},
		{"another hash", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 2"), "anomaly (same version, other hash): cargo a 1.9.0, Cargo.lock\n"},
		{"another hash", uv, uvLock("a 1.9.0 1 2"), uvLock("a 1.9.0 1 3"), "anomaly (same version, other hash): python a 1.9.0, uv.lock\n"},
		{"another hash", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1 #2"), "anomaly, direct (same version, other hash): python a 1.9.0, requirements.txt\n"},
		{"no hash any more", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 -"), "anomaly (no hash): cargo a 1.9.0, Cargo.lock\n"},
		{"no hash any more", uv, uvLock("a 1.9.0 1"), uvLock("a 1.9.0 -"), "anomaly (no hash): python a 1.9.0, uv.lock\n"},
		{"no hash any more", pip, lines("a==1.9.0 #1"), lines("a==1.9.0"), "anomaly, direct (no hash): python a 1.9.0, requirements.txt\n"},
		{"one file more, with no hash", uv, uvLock("a 1.9.0 1"), uvLock("a 1.9.0 1 -"), "anomaly (no hash): python a 1.9.0, uv.lock\n"},
		{"an upgrade with a wheel on another host", uv, uvLock("a 1.9.0 1"), uvLock(wheel("https://x.example/a-1.10.0-py3-none-any.whl")), "anomaly (other source): python a 1.9.0 to 1.10.0 => https://x.example, uv.lock\n"},
		{"an upgrade with the wheel of another project", uv, uvLock("a 1.9.0 1"), uvLock(wheel("https://files.pythonhosted.org/packages/b-1.10.0-py3-none-any.whl")),
			"anomaly (other source): python a 1.9.0 to 1.10.0 => https://files.pythonhosted.org/packages/b-1.10.0-py3-none-any.whl, uv.lock\n"},
		{"a crate that moved to git", cargo, cargoLock("a 1.9.0 1"), cargoLock(git), "anomaly (other source): cargo a 1.9.0 to 1.9.0 => git+https://git.example/a#0123, Cargo.lock\n"},
		{"a crate from git beside the one that was there", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 1", git), "anomaly (other source): cargo a 1.9.0 to 1.9.0 => git+https://git.example/a#0123, Cargo.lock\n"},
		{"a crate that became a folder", cargo, cargoLock("a 1.9.0 1"), cargoLock("name = \"a\"\nversion = \"1.9.0\"\n"), "anomaly (other source): cargo a 1.9.0 to => path, Cargo.lock\n"},
		{"cut off", cargo, cargoLock("a 1.9.0 1"), cargoLock("a 1.9.0 1")[:60], "anomaly (doesn't parse): cargo Cargo.lock, Cargo.lock\n"},
		{"cut off", uv, uvLock("a 1.9.0 1"), uvLock("a 1.9.0 1")[:90], "anomaly (doesn't parse): python uv.lock, uv.lock\n"},
		{"cut off", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1")[:60], "anomaly (doesn't parse): python requirements.txt, requirements.txt\n"},
		{"another format", cargo, cargoLock("a 1.9.0 1"), "version = 5\n", "anomaly (unknown lockfile version): cargo Cargo.lock, Cargo.lock\n"},
		{"another format", uv, uvLock("a 1.9.0 1"), "version = 2\n", "anomaly (unknown lockfile version): python uv.lock, uv.lock\n"},
		{"it was cut off", uv, uvLock("a 1.9.0 1")[:90], uvLock("a 1.9.0 1"), "routine (no code changed): python a 1.9.0, uv.lock\n"},
		{"another text", cargo, cargoLock("a 1.9.0 1", "b 2.0.0 2"), "# x\n" + cargoLock("b 2.0.0 2", "a 1.9.0 1"), "routine (same pins): cargo Cargo.lock, Cargo.lock\n"},
		{"passwords", uv, uvLock("a 1.9.0 1"), uvLock("name = \"a\"\nversion = \"1.10.0\"\nsource = { registry = \"https://me:one@x.example/simple\" }\nwheels = [{ url = \"https://me:two@y.example/a-1.10.0-py3-none-any.whl\", hash = \"" + sha("9") + "\" }]\n"),
			"anomaly (other source): python a 1.9.0 to 1.10.0 => https://***@x.example/simple https://***@y.example, uv.lock\n"},

		// most requirements files have no hash
		{"no hashes: an upgrade", pip, lines("a==1.9.0", "b==2.0.0"), lines("a==1.10.0", "b==2.0.0"), noHashes + "a 1.9.0 to 1.10.0, requirements.txt\n"},
		{"no hashes: a downgrade", pip, lines("a==1.10.0"), lines("a==1.9.0"), "anomaly, direct (downgrade): python a 1.10.0 to 1.9.0, requirements.txt\n"},
		{"no hashes: a new package", pip, lines("a==1.9.0"), lines("a==1.9.0", "b"), noHashes + "b => *, requirements.txt\n"},
		{"no hashes: one that is gone", pip, lines("a==1.9.0", "b"), lines("a==1.9.0"), "routine (removed): python b => *, requirements.txt\n"},
		{"no hashes: a new file", pip, "", lines("a==1.9.0"), noHashes + "a 1.9.0, requirements.txt\n"},
		{"no hashes: another form", pip, lines("A_b==1.9", "c==2"), lines("# x", "c == 2.0 # y", "a.B[x]==1.9.0; python_version > '3'"), same},
		{"no hashes: any version, then one", pip, lines("a"), lines("a==1.9.0"), noHashes + "a => * to 1.9.0, requirements.txt\n"},
		{"no hashes: one version, then any", pip, lines("a==1.9.0"), lines("a>=1"), noHashes + "a 1.9.0 to => >=1, requirements.txt\n"},
		{"no hashes: other limits", pip, lines("a>=1, <2"), lines("a>=1"), noHashes + "a => >=1,<2 to => >=1, requirements.txt\n"},
		{"no hashes: an address", pip, lines("a>=1"), lines("a @ https://me:one@x.example/a.zip"), "anomaly, direct (other source): python a => >=1 to => https://***@x.example/a.zip, requirements.txt\n"},
		{"no hashes: an address alone", pip, "", lines("https://me:one@x.example/a.zip"), noHashes + "https://***@x.example/a.zip => https://***@x.example/a.zip, requirements.txt\n"},
		{"no hashes: a folder", pip, "", lines("-e ./lib"), noHashes + "--editable => ./lib, requirements.txt\n"},
		{"no hashes: a new index", pip, lines("a==1.9.0"), lines("--extra-index-url https://x.example/simple", "a==1.9.0"), noHashes + "--extra-index-url => https://x.example/simple, requirements.txt\n"},
		{"no hashes: another index", pip, lines("-i https://x.example/simple"), lines("-i https://y.example/simple"),
			"anomaly, direct (other source): python --index-url => https://x.example/simple to => https://y.example/simple, requirements.txt\n"},
		{"no hashes: a file that isn't there", pip, "", lines("-r x.in"), noHashes + "--requirement => x.in, requirements.txt\n"},
		{"the first hashes", pip, lines("a==1.9.0", "b==2.0.0"), lines("a==1.9.0 #1", "b==2.0.0 #2"), same},
		{"hashes: a new package with none", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1", "b==2.0.0"), "anomaly, direct (no hash): python b 2.0.0, requirements.txt\n"},
		{"hashes: an upgrade with none", pip, lines("a==1.9.0 #1", "b==2.0.0 #2"), lines("a==1.10.0", "b==2.0.0 #2"), "anomaly, direct (no hash): python a 1.9.0 to 1.10.0, requirements.txt\n"},
		{"hashes: a folder", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1", "-e ./lib"), "anomaly, direct (no hash): python --editable => ./lib, requirements.txt\n"},
		{"hashes: a new index", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1", "--extra-index-url https://x.example/simple"), "anomaly, direct (no hash): python --extra-index-url => https://x.example/simple, requirements.txt\n"},
		{"hashes: a file that isn't there", pip, lines("a==1.9.0 #1"), lines("a==1.9.0 #1", "-c x.in"), "anomaly, direct (no hash): python --constraint => x.in, requirements.txt\n"},
		{"hashes: one version, then any", pip, lines("a==1.9.0 #1"), lines("a>=1 #2"), "anomaly, direct (versions can't be compared): python a 1.9.0 to => >=1, requirements.txt\n"},
		{"hashes: any version, then one", pip, lines("a>=1 #1"), lines("a==1.9.0 #2"), "routine, direct (no code changed): python a => >=1 to 1.9.0, requirements.txt\n"},
		{"hashes: any version, with another one", pip, lines("a>=1 #1"), lines("a>=1 #2"), "routine, direct (no code changed): python a => >=1, requirements.txt\n"},
		{"hashes: another one, and another form of the version", pip, lines("a==1.0 #1"), lines("a==1.0.0 #2"), "anomaly, direct (same version, other hash): python a 1.0 to 1.0.0, requirements.txt\n"},
		{"hashes: two lines for a package", pip, lines("a==1.9.0 #1", "a==1.9.0 #2"), lines("a==1.9.0 #2 #1"), same},
		{"hashes: two lines for a package, and one has none now", pip, lines("a==1.9.0 #1", "a==1.9.0 #2"), lines("a==1.9.0 #1", "a==1.9.0"), "anomaly, direct (no hash): python a 1.9.0, requirements.txt\n"},
	} {
		row{r.file + ": " + r.name, files{r.file: r.was}, files{r.file: r.now}, r.want}.check(t, t.TempDir())
	}
}

// #969: a requirements file counts with the files that it includes, whatever their names are.
func TestIncludes(t *testing.T) {
	const noHashes = "changed, direct (the file has no hashes): python "
	const followed = "routine, direct (no code changed): python "
	base := files{"requirements.txt": lines("-r deps/base.in", "x==1.0"), "deps/base.in": lines("a==1.0", "-c ../limits"), "limits": lines("b==1.0"), "deps/other.in": lines("c==1.0")}
	for _, r := range []row{
		{"nothing changed", base, files{"deps/other.in": lines("c==2.0")}, ""},
		{"a package in one", base, files{"deps/base.in": lines("a==1.1", "-c ../limits")}, noHashes + "a 1.0 to 1.1, deps/base.in\n"},
		{"one that such a file includes", base, files{"limits": lines("b==0.9")}, "anomaly, direct (downgrade): python b 1.0 to 0.9, limits\n"},
		{"one that breaks", base, files{"limits": "--x"}, "anomaly (doesn't parse): python limits, limits\n" + noHashes + "--constraint => ../limits, deps/base.in\n"},
		{"one that is too large", base, files{"limits": strings.Repeat("#", depcheck.MaxFile+1)}, "anomaly (over 16 MiB): python limits, limits\n" + noHashes + "--constraint => ../limits, deps/base.in\n"},
		{"one that is a link now", base, files{"limits": link + "deps/other.in"}, "anomaly (not a regular file): python limits, limits\n" + noHashes + "--constraint => ../limits, deps/base.in\n"},
		{"one that is gone", base, files{"limits": gone}, noHashes + "--constraint => ../limits, deps/base.in\nroutine (removed): python b 1.0, limits\n"},
		{"one with a link above it", base, files{"deps/base.in": gone, "deps/other.in": gone, "deps": link + "real", "real/base.in": base["deps/base.in"]},
			noHashes + "--requirement => deps/base.in, requirements.txt\n" +
				"routine (removed): python --constraint => ../limits, deps/base.in\n" +
				"routine (removed): python a 1.0, deps/base.in\n" +
				"routine (removed): python b 1.0, limits\n"},
		{"a file that was there is included now", base, files{"requirements.txt": base["requirements.txt"] + "-r deps/other.in\n"},
			noHashes + "c 1.0, deps/other.in\n" + followed + "--requirement => deps/other.in, requirements.txt\n"},
		{"another one in its place", base, files{"requirements.txt": lines("-r deps/other.in", "x==1.0")},
			noHashes + "c 1.0, deps/other.in\n" + followed + "--requirement => deps/base.in to => deps/other.in, requirements.txt\n" +
				"routine (removed): python --constraint => ../limits, deps/base.in\n" +
				"routine (removed): python a 1.0, deps/base.in\n" +
				"routine (removed): python b 1.0, limits\n"},
		{"it isn't included any more, and changed", base, files{"requirements.txt": lines("x==1.0"), "deps/base.in": lines("a==2.0")},
			"routine (removed): python --constraint => ../limits, deps/base.in\n" +
				"routine (removed): python a 1.0, deps/base.in\n" +
				"routine (removed): python b 1.0, limits\n" +
				"routine (removed): python --requirement => deps/base.in, requirements.txt\n"},
		{"files that include each other", base, files{"limits": lines("b==1.0", "-r deps/base.in", "-r limits")},
			followed + "--requirement => deps/base.in, limits\n" + followed + "--requirement => limits, limits\n"},
		{"one with hashes in a file with none", base, files{"requirements.txt": base["requirements.txt"] + "-r locked\n", "locked": lines("d==1.0 #1")},
			followed + "d 1.0, locked\n" + followed + "--requirement => locked, requirements.txt\n"},
		{"one with the name of a go.sum", base, files{"requirements.txt": base["requirements.txt"] + "-r x.sum\n", "x.sum": lines("s==1.0")},
			noHashes + "s 1.0, x.sum\n" + followed + "--requirement => x.sum, requirements.txt\n"},
		{"one with the name of a venv's list", base.with(files{"requirements.txt": lines("-r RECORD"), "RECORD": lines("r==1.0")}), files{"node_modules/n/x.js": "x"}, "new, 1 added (new code): npm n, node_modules/n: node_modules/n/x.js\n"},
		{"a yarn.lock from which npm takes something", base, files{"requirements.txt": base["requirements.txt"] + "-r yarn.lock\n", "package-lock.json": npm("node_modules/n 1.0.0 1"), "yarn.lock": lines("y==1.0")},
			noHashes + "--requirement => yarn.lock, requirements.txt\nchanged (no reader for it yet): npm yarn.lock, yarn.lock\nroutine (no code changed): npm n 1.0.0, package-lock.json\n"},
		{"names that no file can have", base, files{"requirements.txt": base["requirements.txt"] + "-r requirements.txt/x\n-r " + strings.Repeat("x", 300) + "\n"},
			noHashes + "--requirement => requirements.txt/x, requirements.txt\n" + noHashes + "--requirement => " + strings.Repeat("x", 300) + ", requirements.txt\n"},
		{"files that no line can mean", base, files{"requirements.txt": base["requirements.txt"] + "-r node_modules/n/x.in\n-r .git/refs/heads/x.in\n-r Cargo.lock\n-r https://x.example/x.in\n-r deps/../limits\n-r \u202ex\n", "\u202ex": lines("u==1.0"),
			"node_modules/n/x.in": lines("n==1.0"), ".git/HEAD": "ref: refs/heads/main\n", ".git/objects/x": "x", ".git/refs/heads/x.in": lines("g==1.0"), "Cargo.lock": cargoLock("r 1.0.0 1")},
			"new, 1 added (new code): npm n, node_modules/n: node_modules/n/x.in\n" +
				noHashes + `--requirement !=> \u{202E}x, requirements.txt` + "\n" +
				noHashes + "--requirement => .git/refs/heads/x.in, requirements.txt\n" +
				noHashes + "--requirement => Cargo.lock, requirements.txt\n" +
				noHashes + "--requirement => deps/../limits, requirements.txt\n" +
				noHashes + "--requirement => https://x.example/x.in, requirements.txt\n" +
				noHashes + "--requirement => node_modules/n/x.in, requirements.txt\n" +
				"routine (no code changed): cargo r 1.0.0, Cargo.lock\n"},
	} {
		r.check(t, t.TempDir())
	}
}

// #969: the pin of an installed Python package is that of a lockfile, if one has the package.
func TestPinsOfAVenv(t *testing.T) {
	const site = ".venv/lib/python3.14/site-packages/"
	dist := func(dir, version, text string) files { // a, with one file
		list := "a-" + version + ".dist-info/RECORD"
		return files{dir + site + list: record("a/x.py", list), dir + site + "a/x.py": text}
	}
	venv := files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n"}
	base := venv.with(dist("", "1.0", "x"), files{"uv.lock": uvLock("a 1.0 1", "b 1.0 2")})
	const list, file = site + "a-1.0.dist-info/RECORD", site + "a/x.py"
	const drift = "drift, 1 changed (files changed, same version): python a 1.0, .venv: " + file + "\n"
	upgrade := dist("", "1.1", "y").with(files{list: gone})
	const upgraded = "1 added, 1 changed, 1 deleted"
	const paths = ".venv: " + list + " " + site + "a-1.1.dist-info/RECORD " + file + "\n"
	const both = "drift, 1 added, 1 changed, 1 deleted (files changed, same version): python a 1.0, " + paths
	sub := func(w files) files { // the venv is in app/, the lockfiles stay
		m := files{}
		for p, text := range w {
			if strings.HasPrefix(p, ".venv/") {
				p = "app/" + p
			}
			m[p] = text
		}
		return m
	}
	inApp := func(want string) string {
		return strings.NewReplacer(".venv: .venv/", "app/.venv: app/.venv/", " .venv/", " app/.venv/").Replace(want)
	}
	sources := func(n int) (entries []string) {
		for i := range n {
			entries = append(entries, fmt.Sprintf("name = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://%d.example/simple\" }\nwheels = [{ url = \"https://%[1]d.example/a-1.0-py3-none-any.whl\", hash = %q }]\n", i, sha("5")))
		}
		return entries
	}
	others := "" // the entries of the second and the other new sources
	for i := range 8 {
		others += fmt.Sprintf("anomaly (other source): python a 1.0 to 1.0 => https://%d.example/simple, uv.lock\n", i+1)
	}
	for _, r := range []row{
		{"a changed file", base, files{file: "planted"}, drift},
		{"another version in the lockfile changes too", base.with(files{"uv.lock": uvLock("a 1.0 1", "a 2.0 3")}), files{file: "planted", "uv.lock": uvLock("a 1.0 1", "a 2.1 4")},
			drift + "routine (no code changed): python a 2.0 to 2.1, uv.lock\n"},
		{"its line in the file beside it changes too", base.with(files{"requirements.txt": lines("a==1.0 #1")}), files{file: "planted", "requirements.txt": lines("a==1.1 #3")},
			drift + "routine, direct (no code changed): python a 1.0 to 1.1, requirements.txt\n"},
		{"an upgrade", base, upgrade.with(files{"uv.lock": uvLock("a 1.1 3", "b 1.0 2")}), "changed, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"an upgrade, and the lockfile has both versions now", base, upgrade.with(files{"uv.lock": uvLock("a 1.0 1", "a 1.1 3", "b 1.0 2")}), "changed, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"an upgrade, and the file beside the uv.lock has it too", base.with(files{"requirements.txt": lines("a==1.0")}), upgrade.with(files{"uv.lock": uvLock("a 1.1 3", "b 1.0 2"), "requirements.txt": lines("a==1.1")}),
			"changed, direct (the file has no hashes): python a 1.0 to 1.1, requirements.txt\nchanged, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"an upgrade that the lockfile doesn't have", base, upgrade, both},
		{"an upgrade, and the lockfile has another version before and after", base.with(files{"uv.lock": uvLock("a 0.9 1")}), upgrade, "changed, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"an upgrade with no source, and the lockfile named one", base.with(files{"uv.lock": uvLock(sources(1)...)}), upgrade.with(files{"uv.lock": gone}),
			"changed, " + upgraded + " (new version, changed code): python a 1.0 => https://0.example/simple to 1.1, " + paths + "routine (removed): python a 1.0 => https://0.example/simple, uv.lock\n"},
		{"the lockfile's pin has another hash, and a nearer lockfile has the new version", sub(base), sub(upgrade).with(files{"uv.lock": uvLock("a 1.0 9", "b 1.0 2"), "app/uv.lock": uvLock("a 1.1 3")}),
			"anomaly (same version, other hash): python a 1.0, uv.lock\n" + inApp("changed, "+upgraded+" (new version, changed code): python a 1.0 to 1.1, "+paths)},
		{"the same, and a nearer lockfile has it", sub(base), sub(upgrade).with(files{"app/uv.lock": uvLock("a 1.1 3")}), inApp(both) + "routine (no code changed): python a 1.1, app/uv.lock\n"},
		{"the same, and the file beside it has it", base, upgrade.with(files{"requirements.txt": lines("a==1.1 #3")}), both + "routine, direct (no code changed): python a 1.1, requirements.txt\n"},
		{"the lockfile is nearer than another one", sub(base).with(files{"app/requirements.txt": lines("a==1.0 #1")}), sub(upgrade).with(files{"app/requirements.txt": lines("a==1.1 #3")}),
			inApp("changed, direct, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths)},
		{"the lockfile has another version than the one that is installed", base.with(files{"uv.lock": uvLock("a 0.9 1")}), files{file: "planted", "uv.lock": uvLock("a 0.8 3")},
			drift + "anomaly (downgrade): python a 0.9 to 0.8, uv.lock\n"},
		{"two other versions", base.with(files{"uv.lock": uvLock("a 0.9 1", "a 2.0 2")}), files{file: "planted", "uv.lock": uvLock("a 0.9 1", "a 2.1 3")},
			drift + "routine (no code changed): python a 2.0 to 2.1, uv.lock\n"},
		{"the same version in another form", base.with(files{"uv.lock": uvLock("a 1 1")}), files{file: "planted"}, strings.Replace(drift, "a 1.0", "a 1", 1)},
		{"another hash", base, files{file: "y", "uv.lock": uvLock("a 1.0 9", "b 1.0 2")}, "anomaly, 1 changed (same version, other hash): python a 1.0, .venv: " + file + "\n"},
		{"no hash any more", base, files{file: "y", "uv.lock": uvLock("a 1.0 -", "b 1.0 2")}, "anomaly, 1 changed (no hash): python a 1.0, .venv: " + file + "\n"},
		{"another source", base, files{file: "y", "uv.lock": uvLock(sources(1)...)}, "anomaly, 1 changed (other source): python a 1.0 to 1.0 => https://0.example/simple, .venv: " + file + "\nroutine (removed): python b 1.0, uv.lock\n"},
		{"a requirements file is all there is", base.with(files{"uv.lock": gone, "requirements.txt": lines("a==1.0")}), upgrade.with(files{"requirements.txt": lines("a==1.1")}),
			"changed, direct, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"the file is one that such a file includes", base.with(files{"uv.lock": gone, "requirements.txt": lines("-r deps/x"), "deps/x": lines("a==1.0")}), upgrade.with(files{"deps/x": lines("a==1.1")}),
			"changed, direct, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"the same, and the file that includes it has it too", base.with(files{"uv.lock": gone, "requirements.txt": lines("-r a.in", "a==1.0 #1"), "a.in": lines("a==1.0")}), upgrade.with(files{"requirements.txt": lines("-r a.in", "a==1.1 #3"), "a.in": lines("a==1.1")}),
			"changed, direct, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths + "changed, direct (the file has no hashes): python a 1.0 to 1.1, a.in\n"},
		{"files of two folders lead to it, that of the root over more of them", base.with(files{"uv.lock": gone, "requirements.txt": lines("-r 1.in"), "1.in": lines("-r 2.in"), "2.in": lines("-r deps/x"), "app/requirements.txt": lines("-r ../deps/x"), "deps/x": lines("-r y"), "deps/y": lines("a==1.0")}),
			upgrade.with(files{"deps/y": lines("a==1.1")}), "changed, direct, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"a line includes a uv.lock", base.with(files{"uv.lock": gone, "requirements.txt": lines("-r deps/uv.lock"), "deps/uv.lock": uvLock("a 1.0 1")}), upgrade.with(files{"deps/uv.lock": uvLock("a 1.1 3")}),
			"changed, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths + "routine (no code changed): python a 1.0 to 1.1, deps/uv.lock\n"},
		{"no lockfile", base.with(files{"uv.lock": gone}), upgrade, "changed, " + upgraded + " (new version, changed code): python a 1.0 to 1.1, " + paths},
		{"no lockfile, and a downgrade", base.with(files{"uv.lock": gone}), dist("", "0.9", "y").with(files{list: gone}),
			"anomaly, " + upgraded + " (downgrade): python a 1.0 to 0.9, .venv: " + site + "a-0.9.dist-info/RECORD " + list + " " + file + "\n"},
		{"the first lockfile", base.with(files{"uv.lock": gone}), files{file: "planted", "uv.lock": uvLock("a 1.0 1")}, drift},
		{"the lockfile is gone", base, files{file: "planted", "uv.lock": gone}, drift + "routine (removed): python a 1.0, uv.lock\nroutine (removed): python b 1.0, uv.lock\n"},
		{"it is gone from both", base, files{list: gone, file: gone, "uv.lock": uvLock("b 1.0 2")}, "routine, 2 deleted (removed): python a 1.0, .venv\n"},
		{"it is gone from the lockfile", base, files{"uv.lock": uvLock("b 1.0 2")}, "routine (removed): python a 1.0, uv.lock\n"},
		{"eight sources", base.with(files{"uv.lock": uvLock(sources(8)...)}), files{file: "planted"}, strings.Replace(drift, "a 1.0", "a 1.0 => https://0.example/simple", 1)},
		{"nine more in front of its own", base, files{file: "planted", "uv.lock": uvLock(append(sources(9), "a 1.0 1", "b 1.0 2")...)},
			"anomaly, 1 changed (other source): python a 1.0 to 1.0 => https://0.example/simple, .venv: " + file + "\n" + others},
	} {
		r.check(t, t.TempDir())
	}
}

// #969: a file can have any number of pins of one package. If each of these were compared with all others, it would take minutes.
func TestManyPinsOfOnePackage(t *testing.T) {
	const n, site = 40000, ".venv/lib/python3.14/site-packages/"
	many := func(head, entry string) string { // n entries, with %[1]d for the number of each
		var b strings.Builder
		b.WriteString(head)
		for i := range n {
			fmt.Fprintf(&b, entry, i)
		}
		return b.String()
	}
	crates := func(host string) string {
		return many("version = 4\n", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://"+host+".example/%[1]d#0123\"\n")
	}
	wheels := func(host string) string {
		return many("version = 1\nrequires-python = \">=3.14\"\n", "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://"+host+"%[1]d.example/\" }\n"+
			"wheels = [{ url = \"https://"+host+"%[1]d.example/a-1.0-py3-none-any.whl\", hash = \"sha256:"+host+"%063[1]d\" }]\n")
	}
	venv := func(text string) files {
		return files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n", site + "a-1.0.dist-info/RECORD": record("a/x.py", "a-1.0.dist-info/RECORD"), site + "a/x.py": text}
	}
	for _, r := range []struct {
		name     string
		was, now files
		items    int
	}{
		{"versions", files{"requirements.txt": many("", "a==1.%d\n")}, files{"requirements.txt": many("", "a==2.%d\n")}, n},
		{"ranges", files{"requirements.txt": many("", "a>=1.%d\n")}, files{"requirements.txt": many("", "a>=2.%d\n")}, n},
		{"hashes", files{"requirements.txt": many("", "a==1.0 --hash=sha256:%064d\n")}, files{"requirements.txt": many("", "a==1.0 --hash=sha256:a%063d\n")}, 1},
		{"files that aren't there", files{}, files{"requirements.txt": many("", "-r x%d\n")}, n},
		// each new one is compared with one of the base, and the others are gone
		{"sources of a crate", files{"Cargo.lock": crates("x")}, files{"Cargo.lock": crates("y")}, 2*n - 1},
		{"sources of an installed package", venv("x").with(files{"uv.lock": wheels("a")}), venv("y").with(files{"uv.lock": wheels("b")}), 2*n - 1},
	} {
		t.Run(r.name, func(t *testing.T) {
			base, snap := t.TempDir(), t.TempDir()
			r.was.put(t, base)
			r.now.put(t, snap)
			start := time.Now()
			got, err := Report(base, snap, t.TempDir())
			took := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			if items := len(got.High) + len(got.Routine.Direct) + len(got.Routine.Rest); items != r.items || took > 30*time.Second {
				t.Errorf("%d items after %v, want %d", items, took, r.items)
			}
			t.Log(took)
		})
	}
}
